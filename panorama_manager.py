#!/usr/bin/env python3
"""
Manage objects and security rules in Panorama device groups (and the shared
scope) using the pan-os-python SDK.

Configuration can be supplied either as an Excel workbook (.xlsx/.xlsm) or as
a JSON file (.json).

Supported configuration sections
--------------------------------
* Objects (native pan-os-python classes):
      address_object, address_group, service_object, service_group,
      url_category, external_dynamic_list, tag, application_tag,
      application_filter, application_group
* Rules:
      pre-rulebase, post-rulebase

Security profiles and profile groups are not managed by this script.  Rules
may still reference profiles that already exist on Panorama.

Excel format
------------
* Optional sheet named "metadata" (or "meta"/"config"/"settings"): rows of
  key/value pairs in columns A/B. Supported keys: ``audit_comment``.
* One sheet per object type / rulebase. Sheet names are matched
  case-insensitively; ``-``/space are treated as ``_``.
* Each sheet must have a header row with a ``location`` column and a
  ``name`` column; any other columns map to pan-os-python attribute names
  (case-insensitive). Header names may use spaces or dashes in place of
  underscores (for example ``Destination Port`` or ``from-zone``).
* List-valued attributes are written as comma-separated strings and
  automatically split into Python lists.
* Boolean attributes (disabled, negate_source, negate_destination, ...) accept
  true/false, yes/no, 1/0.
* Rule ``move`` parameters are provided as a JSON string in a ``move`` column,
  e.g. ``{"location": "before", "ref": "rule-name"}``, or as separate
  ``move_location`` / ``move_ref`` columns.

JSON format
-----------
A flat mapping of the same shape as the parsed Excel data::

    {
      "audit_comment": "CHG1234567",
      "Shared": {
        "address_object": [{"name": "web", "value": "10.0.0.1"}],
        "pre-rulebase": [{"name": "allow-web", "source": ["web"],
                          "action": "allow"}]
      }
    }
"""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import re
import sys
from enum import Enum
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from panos.objects import (
    AddressGroup,
    AddressObject,
    ApplicationFilter,
    ApplicationGroup,
    ApplicationTag,
    CustomUrlCategory,
    Edl,
    ServiceGroup,
    ServiceObject,
    Tag,
)
from panos.panorama import DeviceGroup, Panorama
from panos.policies import PostRulebase, PreRulebase, RuleAuditComment, SecurityRule

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)

AUDIT_COMMENT_RE = re.compile(r"^(CHG[0-9]{7}|RITM[0-9]{7}|INC[0-9]{8})$")

OBJECT_TYPES: Dict[str, type] = {
    "address_object": AddressObject,
    "address_group": AddressGroup,
    "service_object": ServiceObject,
    "service_group": ServiceGroup,
    "url_category": CustomUrlCategory,
    "external_dynamic_list": Edl,
    "tag": Tag,
    "application_tag": ApplicationTag,
    "application_filter": ApplicationFilter,
    "application_group": ApplicationGroup,
}

RULEBASE_TYPES: Dict[str, type] = {
    "pre-rulebase": PreRulebase,
    "post-rulebase": PostRulebase,
}

LIST_FIELDS: Dict[str, set] = {
    "address_object": {"tag"},
    "address_group": {"static_value", "tag"},
    "service_object": {"tag"},
    "service_group": {"value", "tag"},
    "url_category": {"url_value"},
    "external_dynamic_list": {"exceptions"},
    "application_tag": {"tags"},
    "application_filter": {
        "category",
        "subcategory",
        "technology",
        "risk",
        "tag",
    },
    "application_group": {"value", "tag"},
    "pre-rulebase": {
        "source",
        "destination",
        "source_hip",
        "destination_hip",
        "application",
        "service",
        "category",
        "source_user",
        "hip_profiles",
        "fromzone",
        "tozone",
        "tag",
        "target",
        "source_devices",
        "destination_devices",
    },
    "post-rulebase": {
        "source",
        "destination",
        "source_hip",
        "destination_hip",
        "application",
        "service",
        "category",
        "source_user",
        "hip_profiles",
        "fromzone",
        "tozone",
        "tag",
        "target",
        "source_devices",
        "destination_devices",
    },
}

BOOLEAN_FIELDS = {
    "disabled",
    "negate_source",
    "negate_destination",
    "negate_target",
    "log_start",
    "log_end",
    "icmp_unreachable",
    "disable_server_response_inspection",
    "expand_domain",
    "source_translation_static_bi_directional",
}

_RULE_FIELD_ALIASES = {
    "rule_name": "name",
    "from_zone": "fromzone",
    "fromzone_name": "fromzone",
    "from": "fromzone",
    "source_zone": "fromzone",
    "to_zone": "tozone",
    "tozone_name": "tozone",
    "to": "tozone",
    "destination_zone": "tozone",
    "source_address": "source",
    "source_addresses": "source",
    "src": "source",
    "destination_address": "destination",
    "destination_addresses": "destination",
    "dst": "destination",
    "url_category": "category",
    "url_categories": "category",
    "source_users": "source_user",
    "user": "source_user",
    "applications": "application",
    "app": "application",
    "services": "service",
    "log_forwarding": "log_setting",
    "log_forwarding_profile": "log_setting",
    "tags": "tag",
}

FIELD_ALIASES: Dict[str, Dict[str, str]] = {
    "address_object": {
        "ip_address": "value",
        "address": "value",
        "address_value": "value",
    },
    "address_group": {
        "member_names": "static_value",
        "members": "static_value",
        "members_list": "static_value",
        "static_members": "static_value",
        "filter_criteria": "dynamic_value",
        "dynamic_filter": "dynamic_value",
    },
    "service_object": {
        "port": "destination_port",
        "destination": "destination_port",
        "dst_port": "destination_port",
        "destination_ports": "destination_port",
    },
    "service_group": {
        "members": "value",
        "services": "value",
        "service_names": "value",
    },
    "url_category": {
        "value": "url_value",
        "url_list": "url_value",
        "urls": "url_value",
        "members": "url_value",
    },
    "external_dynamic_list": {
        "url": "source",
        "type": "edl_type",
        "list_type": "edl_type",
    },
    "application_tag": {"value": "tags"},
    "application_group": {"members": "value"},
    "pre-rulebase": _RULE_FIELD_ALIASES,
    "post-rulebase": _RULE_FIELD_ALIASES,
}

SHEET_NAME_ALIASES = {
    "address_object": "address_object",
    "address_objects": "address_object",
    "addressobject": "address_object",
    "addresses": "address_object",
    "address_group": "address_group",
    "address_groups": "address_group",
    "addressgroup": "address_group",
    "service_object": "service_object",
    "service_objects": "service_object",
    "serviceobject": "service_object",
    "services": "service_object",
    "service_group": "service_group",
    "service_groups": "service_group",
    "servicegroup": "service_group",
    "url_category": "url_category",
    "url_categories": "url_category",
    "custom_url_category": "url_category",
    "custom_url_categories": "url_category",
    "urlcategory": "url_category",
    "external_dynamic_list": "external_dynamic_list",
    "external_dynamic_lists": "external_dynamic_list",
    "externaldynamiclist": "external_dynamic_list",
    "edl": "external_dynamic_list",
    "edls": "external_dynamic_list",
    "pre_rulebase": "pre-rulebase",
    "pre_rules": "pre-rulebase",
    "prerulebase": "pre-rulebase",
    "pre": "pre-rulebase",
    "post_rulebase": "post-rulebase",
    "post_rules": "post-rulebase",
    "postrulebase": "post-rulebase",
    "post": "post-rulebase",
    "tag": "tag",
    "tags": "tag",
    "application_tag": "application_tag",
    "application_tags": "application_tag",
    "application_filter": "application_filter",
    "application_filters": "application_filter",
    "application_group": "application_group",
    "application_groups": "application_group",
}

META_SHEET_NAMES = {"meta", "metadata", "config", "settings"}

# Bottom-up creation order. Each entry depends only on entries before it.
# Deletion is the reverse of this list.
CREATION_ORDER = [
    "tag",
    "address_object",
    "service_object",
    "external_dynamic_list",
    "url_category",
    "application_tag",
    "address_group",
    "service_group",
    "application_filter",
    "application_group",
    "pre-rulebase",
    "post-rulebase",
]

_ACTION_WORDS = {
    "create": "Creating",
    "delete": "Deleting",
    "list": "Listing",
    "move": "Moving",
}

_OBJECT_LABELS = {
    "address_object": "address objects",
    "address_group": "address groups",
    "service_object": "service objects",
    "service_group": "service groups",
    "url_category": "URL categories",
    "external_dynamic_list": "external dynamic lists",
    "tag": "tags",
    "application_tag": "application tags",
    "application_filter": "application filters",
    "application_group": "application groups",
}

_TRUE_STRINGS = {"true", "yes", "y", "1", "on"}
_FALSE_STRINGS = {"false", "no", "n", "0", "off"}


def _log_section(message: str) -> None:
    logger.info("=" * 60)
    logger.info(message)
    logger.info("=" * 60)


def _normalize_key(name: Any) -> str:
    key = str(name).strip().lower().replace("-", "_")
    key = re.sub(r"\s+", "_", key)
    key = re.sub(r"_+", "_", key)
    return key.strip("_")


def _normalize_sheet_name(name: str) -> Optional[str]:
    return SHEET_NAME_ALIASES.get(_normalize_key(name))


def _clean_cell(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        if isinstance(value, float) and value.is_integer():
            return str(int(value))
        return str(value)
    if isinstance(value, str):
        s = value.strip()
        return s if s else None
    return value


def _parse_bool(value: Any) -> Tuple[Optional[bool], bool]:
    if isinstance(value, bool):
        return value, True
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value), True
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in _TRUE_STRINGS:
            return True, True
        if lowered in _FALSE_STRINGS:
            return False, True
    return None, False


def _apply_field_aliases(object_key: str, record: Dict[str, Any]) -> Dict[str, Any]:
    aliases = FIELD_ALIASES.get(object_key, {})
    result: Dict[str, Any] = {}
    for raw_key, value in record.items():
        key = _normalize_key(raw_key)
        key = aliases.get(key, key)
        if key in result and result[key] != value:
            logger.warning(
                "Field '%s' from column '%s' overwrites an earlier value; "
                "keeping the last one.",
                key,
                raw_key,
            )
        result[key] = value
    return result


@lru_cache(maxsize=None)
def _known_param_names(cls: type) -> Optional[frozenset]:
    try:
        probe = cls()
    except Exception:
        return None
    params = getattr(probe, "_params", None)
    if not params:
        return None
    return frozenset(param.name for param in params) | {"name"}


def _filter_params(
    cls: type, params: Dict[str, Any], record_name: str = ""
) -> Dict[str, Any]:
    """Drop fields the SDK class does not support, logging them loudly."""
    known = _known_param_names(cls)
    if known is None:
        return dict(params)

    unknown = sorted(set(params) - known)
    if unknown:
        label = f"{cls.__name__} '{record_name}'" if record_name else cls.__name__
        logger.warning(
            "Ignoring unsupported field(s) for %s: %s",
            label,
            ", ".join(unknown),
        )
    return {key: value for key, value in params.items() if key in known}


def _parse_move(value: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(value, dict):
        logger.warning("The 'move' value must be a JSON object, got %r", value)
        return None

    move = dict(value)
    allowed = {"location", "ref", "update"}
    unexpected = sorted(set(move) - allowed)
    if unexpected:
        logger.warning(
            "Ignoring unsupported move parameter(s): %s", ", ".join(unexpected)
        )
        for key in unexpected:
            move.pop(key, None)

    if "update" in move:
        parsed_update, recognised = _parse_bool(move["update"])
        if not recognised:
            logger.warning("Invalid move 'update' value %r", move["update"])
            move.pop("update")
        else:
            move["update"] = parsed_update

    location = move.get("location")
    if location is not None:
        location = str(location).strip().lower()
        move["location"] = location
    if location not in ("before", "after", "top", "bottom"):
        logger.warning(
            "Invalid move location %r; expected before/after/top/bottom",
            location,
        )
        return None
    if location in ("before", "after") and not move.get("ref"):
        logger.warning("A move with location '%s' requires a rule 'ref'", location)
        return None
    if "ref" in move and move["ref"] is not None:
        move["ref"] = str(move["ref"]).strip()
    return move


def _coerce_record_fields(object_key: str, record: Dict[str, Any]) -> Dict[str, Any]:
    result = _apply_field_aliases(object_key, record)

    if object_key in RULEBASE_TYPES:
        move_location = result.pop("move_location", None)
        move_ref = result.pop("move_ref", None)
        if move_location:
            move: Dict[str, Any] = {"location": str(move_location).strip().lower()}
            if move_ref:
                move["ref"] = str(move_ref).strip()
            result.setdefault("move", move)
        elif move_ref:
            logger.warning(
                "Ignoring move_ref '%s' because move_location is missing",
                move_ref,
            )

        if "move" in result:
            raw_move = result["move"]
            if isinstance(raw_move, str):
                text = raw_move.strip()
                if not text:
                    result.pop("move")
                else:
                    try:
                        raw_move = json.loads(text)
                    except json.JSONDecodeError:
                        logger.warning("Invalid JSON in 'move' column: %r", text)
                        result.pop("move")
                    else:
                        parsed = _parse_move(raw_move)
                        if parsed:
                            result["move"] = parsed
                        else:
                            result.pop("move")
            else:
                parsed = _parse_move(raw_move)
                if parsed:
                    result["move"] = parsed
                else:
                    result.pop("move")

    for field in LIST_FIELDS.get(object_key, set()):
        if field in result and isinstance(result[field], str):
            result[field] = [
                item.strip() for item in result[field].split(",") if item.strip()
            ]

    for field in BOOLEAN_FIELDS:
        if field not in result:
            continue
        parsed, recognised = _parse_bool(result[field])
        if not recognised:
            logger.warning(
                "Field '%s' for %s '%s' has a non-boolean value %r; "
                "the field will be ignored.",
                field,
                object_key,
                result.get("name", ""),
                result[field],
            )
            result.pop(field)
            continue
        result[field] = parsed

    return result


def _load_config_from_excel(path: Path) -> Dict[str, Any]:
    try:
        from openpyxl import load_workbook
    except ImportError as exc:  # pragma: no cover
        raise ImportError(
            "openpyxl is required to read Excel configs. Install with "
            "`pip install openpyxl`."
        ) from exc

    wb = load_workbook(path, data_only=True, read_only=True)
    cfg_data: Dict[str, Any] = {}
    audit_comment: Optional[str] = None

    try:
        for sheet_name in wb.sheetnames:
            if _normalize_key(sheet_name) not in META_SHEET_NAMES:
                continue
            ws = wb[sheet_name]
            for row in ws.iter_rows(values_only=True):
                if not row or row[0] is None:
                    continue
                key = _normalize_key(row[0])
                val = _clean_cell(row[1]) if len(row) > 1 else None
                if key == "audit_comment" and val:
                    audit_comment = str(val)
            break

        for sheet_name in wb.sheetnames:
            if _normalize_key(sheet_name) in META_SHEET_NAMES:
                continue

            object_key = _normalize_sheet_name(sheet_name)
            if object_key is None:
                logger.warning("Skipping unrecognized sheet: %s", sheet_name)
                continue

            ws = wb[sheet_name]
            rows_iter = ws.iter_rows(values_only=True)
            try:
                header_row = next(rows_iter)
            except StopIteration:
                continue

            headers = [
                _normalize_key(h) if h is not None else "" for h in header_row
            ]
            header_idx: Dict[str, int] = {}
            for idx, header in enumerate(headers):
                if not header:
                    continue
                if header in header_idx:
                    logger.warning(
                        "Sheet '%s' has duplicate column '%s'; using the last one",
                        sheet_name,
                        header,
                    )
                header_idx[header] = idx

            if "location" not in header_idx:
                logger.warning(
                    "Sheet '%s' is missing a 'location' column, skipping",
                    sheet_name,
                )
                continue

            if "name" not in header_idx:
                logger.warning(
                    "Sheet '%s' is missing a 'name' column, skipping", sheet_name
                )
                continue

            for row in rows_iter:
                if not any(v is not None for v in row):
                    continue

                record: Dict[str, Any] = {}
                for header, idx in header_idx.items():
                    if idx >= len(row):
                        continue
                    cleaned = _clean_cell(row[idx])
                    if cleaned is None or cleaned == "":
                        continue
                    record[header] = cleaned

                device_group = record.pop("location", None)
                if not device_group:
                    logger.warning(
                        "Row without location on sheet '%s', skipping", sheet_name
                    )
                    continue

                if not record.get("name"):
                    logger.warning(
                        "Row without a name on sheet '%s', skipping", sheet_name
                    )
                    continue

                cfg_data.setdefault(
                    str(device_group).strip(), {}
                ).setdefault(object_key, []).append(record)
    finally:
        wb.close()

    if audit_comment:
        cfg_data["audit_comment"] = audit_comment

    return cfg_data


def _load_config_from_json(path: Path) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8-sig") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("the JSON configuration must be an object at the top level")
    return data


def _dedupe_records(
    records: List[Dict[str, Any]],
    key_func: Callable[[Dict[str, Any]], Tuple],
    label: str,
) -> List[Dict[str, Any]]:
    seen: Dict[Tuple, int] = {}
    deduped: List[Optional[Dict[str, Any]]] = []
    for record in records:
        key = key_func(record)
        if key in seen:
            logger.warning(
                "Duplicate %s %r in the configuration; keeping the last entry.",
                label,
                key,
            )
            deduped[seen[key]] = None
        seen[key] = len(deduped)
        deduped.append(record)
    return [record for record in deduped if record is not None]


def _split_config(data: Dict[str, Any]) -> Dict[str, Any]:
    """Split a flat {dg: {type: [...]}} config into objects/rules sections.

    Returns:
        {
            "objects": {dg: {object_key: [records]}},
            "rules":   {dg: {rulebase_key: [records]}},
            "audit_comment": <str or None>,
            "errors": [<load error>],
        }
    """
    audit_comment = data.get("audit_comment")
    load_errors: List[str] = []
    objects_cfg: Dict[str, Dict[str, List[Dict]]] = {}
    rules_cfg: Dict[str, Dict[str, List[Dict]]] = {}

    for dg, type_map in data.items():
        if dg in ("audit_comment", "commit"):
            continue
        if not isinstance(type_map, dict):
            message = f"{dg}: expected a mapping of configuration sections"
            logger.error("%s", message)
            load_errors.append(message)
            continue

        for raw_type_key, records in type_map.items():
            if not isinstance(records, list):
                message = f"{dg}.{raw_type_key}: expected a list of records"
                logger.error("%s", message)
                load_errors.append(message)
                continue

            if raw_type_key in OBJECT_TYPES or raw_type_key in RULEBASE_TYPES:
                type_key = raw_type_key
            else:
                type_key = _normalize_sheet_name(raw_type_key)

            if type_key is None:
                logger.warning(
                    "Unknown config key '%s' under device group '%s', ignoring",
                    raw_type_key,
                    dg,
                )
                continue

            coerced: List[Dict] = []
            for record in records:
                if not isinstance(record, dict):
                    message = f"{dg}.{type_key}: record is not an object"
                    logger.error("%s", message)
                    load_errors.append(message)
                    continue
                coerced.append(_coerce_record_fields(type_key, record))

            if not coerced:
                continue

            if type_key in RULEBASE_TYPES:
                target = rules_cfg.setdefault(dg, {}).setdefault(type_key, [])
            else:
                target = objects_cfg.setdefault(dg, {}).setdefault(type_key, [])
            target.extend(coerced)

    for dg, sections in list(objects_cfg.items()):
        for type_key, records in list(sections.items()):
            sections[type_key] = _dedupe_records(
                records,
                lambda rec: str(rec.get("name", "")),
                type_key,
            )
    for dg, sections in list(rules_cfg.items()):
        for rulebase_key, records in list(sections.items()):
            sections[rulebase_key] = _dedupe_records(
                records,
                lambda rec: str(rec.get("name", "")),
                rulebase_key,
            )

    return {
        "objects": objects_cfg,
        "rules": rules_cfg,
        "audit_comment": audit_comment,
        "errors": load_errors,
    }


def _load_config(path: Path) -> Dict[str, Any]:
    suffix = path.suffix.lower()
    if suffix in (".xlsx", ".xlsm", ".xltx", ".xltm"):
        raw = _load_config_from_excel(path)
    elif suffix == ".json":
        raw = _load_config_from_json(path)
    else:
        raise ValueError(
            f"Unsupported configuration file '{path.name}'. "
            "Expected .xlsx/.xlsm (Excel) or .json."
        )
    return _split_config(raw)


def _validate_object_record(
    type_key: str, record: Dict[str, Any], require_complete: bool
) -> List[str]:
    errors: List[str] = []
    name = record.get("name")
    label = f"{type_key} '{name}'"

    known = _known_param_names(OBJECT_TYPES[type_key])
    if known is not None:
        unknown = sorted(set(record) - known)
        if unknown:
            logger.warning(
                "Unsupported field(s) for %s: %s", label, ", ".join(unknown)
            )

    if not name:
        return [f"{type_key}: record is missing a name"]

    if not require_complete:
        return errors

    if type_key == "address_object" and not record.get("value"):
        errors.append(f"{label}: 'value' is required")
    elif type_key == "service_object":
        if not record.get("destination_port"):
            errors.append(f"{label}: 'destination_port' is required")
        protocol = str(record.get("protocol", "tcp")).lower()
        if protocol not in ("tcp", "udp", "sctp"):
            errors.append(f"{label}: unsupported protocol '{protocol}'")
    elif type_key == "external_dynamic_list":
        if not record.get("source"):
            errors.append(f"{label}: 'source' is required")
        edl_type = str(record.get("edl_type", "ip")).lower()
        if edl_type not in (
            "ip",
            "domain",
            "url",
            "predefined-ip",
            "predefined-url",
        ):
            errors.append(f"{label}: unsupported EDL type '{edl_type}'")
    elif type_key == "url_category" and not record.get("url_value"):
        logger.warning("%s: no 'url_value' entries were configured", label)

    if type_key == "address_group":
        has_static = bool(record.get("static_value"))
        has_dynamic = bool(record.get("dynamic_value"))
        if has_static and has_dynamic:
            errors.append(
                f"{label}: an address group cannot be both static and dynamic"
            )
        if not has_static and not has_dynamic:
            logger.warning("%s: no members or filter were configured", label)

    return errors


def validate_config(
    cfg_data: Dict[str, Any], operation: str = "create"
) -> List[str]:
    errors: List[str] = list(cfg_data.get("errors") or [])
    require_complete = operation == "create"

    objects_cfg = cfg_data.get("objects") or {}
    rules_cfg = cfg_data.get("rules") or {}

    for dg, sections in objects_cfg.items():
        for type_key, records in sections.items():
            seen_names: Dict[str, bool] = {}
            for record in records:
                name = record.get("name")
                if name:
                    key = str(name)
                    if key in seen_names:
                        errors.append(
                            f"{dg}: duplicate {type_key} '{name}'"
                        )
                    seen_names[key] = True
                errors.extend(
                    _validate_object_record(type_key, record, require_complete)
                )

    for dg, sections in rules_cfg.items():
        for rulebase_key, records in sections.items():
            seen_names: Dict[str, bool] = {}
            for record in records:
                name = record.get("name")
                if not name:
                    errors.append(f"{dg}/{rulebase_key}: rule is missing a name")
                    continue
                key = str(name)
                if key in seen_names:
                    errors.append(
                        f"{dg}/{rulebase_key}: duplicate rule '{name}'"
                    )
                seen_names[key] = True

                if require_complete and not record.get("action"):
                    errors.append(
                        f"{dg}/{rulebase_key}: rule '{name}' is missing 'action'"
                    )

                if record.get("move"):
                    move = record["move"]
                    if not isinstance(move, dict):
                        errors.append(
                            f"{dg}/{rulebase_key}: rule '{name}' has invalid "
                            "move parameters"
                        )
                    elif move.get("location") in ("before", "after") and not move.get(
                        "ref"
                    ):
                        errors.append(
                            f"{dg}/{rulebase_key}: rule '{name}' move requires a ref"
                        )

                known = _known_param_names(SecurityRule)
                if known is not None:
                    allowed = set(known) | {"move"}
                    unknown = sorted(set(record) - allowed)
                    if unknown:
                        logger.warning(
                            "Unsupported field(s) for rule '%s' in '%s': %s",
                            name,
                            dg,
                            ", ".join(unknown),
                        )

    return errors


class OperationType(Enum):
    CREATE = "create"
    DELETE = "delete"
    LIST = "list"
    MOVE = "move"

    @classmethod
    def from_string(cls, value: str) -> "OperationType":
        try:
            return cls(value.lower())
        except ValueError:
            raise ValueError(
                f"Invalid operation: {value}. "
                "Must be 'create', 'delete', 'list', or 'move'"
            ) from None


class PanoramaManager:
    """Manage objects and security rules on a Panorama."""

    def __init__(
        self,
        hostname: str,
        username: Optional[str] = None,
        password: Optional[str] = None,
        api_key: Optional[str] = None,
        audit_comment: Optional[str] = None,
        commit_changes: bool = False,
        **kwargs,
    ):
        self.hostname = hostname
        self.username = username
        self.audit_comment = audit_comment
        self.commit_changes = commit_changes
        self.scope = None
        self.object_type = None
        self.rulebase = None

        # Caches: each scope is refreshed once per run instead of once per
        # object, which keeps large runs from issuing thousands of API calls.
        self._device_groups: Optional[List[DeviceGroup]] = None
        self._object_cache: Dict[type, Dict[str, Any]] = {}
        self._rule_cache: Dict[int, Dict[str, SecurityRule]] = {}

        if api_key:
            self.panorama = Panorama(hostname, api_key=api_key)
        elif username and password:
            self.panorama = Panorama(
                hostname, api_username=username, api_password=password
            )
        else:
            raise ValueError("Either api_key or username/password must be provided")

    def _ensure_device_groups(self) -> List[DeviceGroup]:
        if self._device_groups is None:
            self._device_groups = list(DeviceGroup.refreshall(self.panorama))
        return self._device_groups

    def _get_device_group(self, device_group_name: str) -> Optional[DeviceGroup]:
        for dg in self._ensure_device_groups():
            if dg.name == device_group_name:
                return dg
        return None

    @staticmethod
    def _ensure_rulebase(parent, rulebase_cls):
        for child in getattr(parent, "children", []):
            if isinstance(child, rulebase_cls):
                return child
        return parent.add(rulebase_cls())

    def _set_scope(self, device_group_name: str) -> bool:
        self.scope = None
        self.rulebase = None
        self._object_cache.clear()
        self._rule_cache.clear()

        if device_group_name.strip().lower() == "shared":
            self.scope = self.panorama
            return True

        device_group = self._get_device_group(device_group_name)
        if not device_group:
            available = ", ".join(
                sorted(dg.name for dg in (self._device_groups or []))
            )
            logger.warning(
                "Error: device group '%s' does not exist (available: %s)",
                device_group_name,
                available or "none",
            )
            return False
        self.scope = device_group
        return True

    def _get_existing_object(self, object_type: type, name: str):
        cache = self._object_cache.get(object_type)
        if cache is None:
            cache = {}
            for obj in object_type.refreshall(self.scope):
                if obj.name is not None:
                    cache[obj.name] = obj
            self._object_cache[object_type] = cache
        return cache.get(name)

    def _upsert(self, object_type: type, name: str, params: Dict) -> bool:
        try:
            params = _filter_params(object_type, params, name)
            existing = self._get_existing_object(object_type, name)
            if existing:
                logger.info(
                    "%s '%s' already exists, updating...",
                    object_type.__name__,
                    name,
                )
                for key, value in params.items():
                    setattr(existing, key, value)
                existing.apply()
                return True

            logger.info(
                "%s '%s' does not exist, creating...", object_type.__name__, name
            )
            new_obj = object_type(name=name, **params)
            self.scope.add(new_obj)
            new_obj.create()
            self._object_cache.setdefault(object_type, {})[name] = new_obj
            return True
        except Exception as exc: - keep processing other objects
            logger.error(
                "Error managing %s '%s': %s", object_type.__name__, name, exc
            )
            return False

    def _delete_object(self, object_type: type, name: str) -> bool:
        try:
            existing = self._get_existing_object(object_type, name)
            if not existing:
                logger.warning("%s '%s' not found", object_type.__name__, name)
                return False
            existing.delete()
            self._object_cache.get(object_type, {}).pop(name, None)
            logger.info("Deleted %s '%s'", object_type.__name__, name)
            return True
        except Exception as exc:
            logger.error(
                "Error deleting %s '%s': %s", object_type.__name__, name, exc
            )
            return False

    def _get_existing_rule(self, rule_name: str) -> Optional[SecurityRule]:
        if self.rulebase is None:
            return None
        cache_key = id(self.rulebase)
        cache = self._rule_cache.get(cache_key)
        if cache is None:
            cache = {
                rule.name: rule for rule in SecurityRule.refreshall(self.rulebase)
            }
            self._rule_cache[cache_key] = cache
        return cache.get(rule_name)

    def create_or_update_rule(self, rule_params: Dict) -> bool:
        rule_name = rule_params.get("name")
        if not rule_name:
            logger.error("Rule is missing a name; skipping")
            return False

        params = {
            key: value for key, value in rule_params.items() if key != "name"
        }
        params = _filter_params(SecurityRule, params, rule_name)

        try:
            existing_rule = self._get_existing_rule(rule_name)
            if existing_rule:
                logger.info("Rule '%s' already exists, updating...", rule_name)
                for key, value in params.items():
                    setattr(existing_rule, key, value)
                existing_rule.apply()
                if self.audit_comment:
                    RuleAuditComment(existing_rule).update(self.audit_comment)
                logger.info("Rule '%s' updated successfully.", rule_name)
                return True

            logger.info("Rule '%s' does not exist, creating...", rule_name)
            if self.rulebase is None:
                raise RuntimeError("No rulebase selected")

            new_rule = SecurityRule(name=rule_name, **params)
            self.rulebase.add(new_rule)
            new_rule.create()
            self._rule_cache.setdefault(id(self.rulebase), {})[rule_name] = new_rule
            if self.audit_comment:
                RuleAuditComment(new_rule).update(self.audit_comment)
            logger.info("Rule '%s' created successfully.", rule_name)
            return True
        except Exception as exc:
            logger.error("Failed to upsert rule '%s': %s", rule_name, exc)
            return False

    def move_rule(self, rule_name: str, move_params: Dict) -> bool:
        if not isinstance(move_params, dict):
            logger.error(
                "Move parameters for rule '%s' must be a mapping, got %r",
                rule_name,
                move_params,
            )
            return False
        try:
            existing_rule = self._get_existing_rule(rule_name)
            if not existing_rule:
                logger.warning("Rule '%s' does not exist.", rule_name)
                return False
            existing_rule.move(**move_params)
            logger.info("Rule '%s' moved successfully.", rule_name)
            return True
        except Exception as exc:
            logger.error("Failed to move rule '%s': %s", rule_name, exc)
            return False

    def delete_rule(self, rule_name: str) -> bool:
        try:
            existing_rule = self._get_existing_rule(rule_name)
            if not existing_rule:
                logger.warning("Rule '%s' does not exist.", rule_name)
                return False
            existing_rule.delete()
            if self.rulebase is not None:
                self._rule_cache.get(id(self.rulebase), {}).pop(rule_name, None)
            logger.info("Rule '%s' deleted successfully.", rule_name)
            return True
        except Exception as exc:
            logger.error("Failed to delete rule '%s': %s", rule_name, exc)
            return False

    def list_rule(self, rule_name: str) -> bool:
        try:
            existing_rule = self._get_existing_rule(rule_name)
            if existing_rule:
                logger.info("%s", existing_rule.about())
                return True
            logger.warning("Rule '%s' does not exist.", rule_name)
            return False
        except Exception as exc:
            logger.error("Failed to list rule '%s': %s", rule_name, exc)
            return False

    def _validate_audit_comment(self) -> bool:
        if not self.audit_comment:
            logger.error(
                "Rule creation requires an audit comment "
                "(CHG#######, RITM#######, or INC########) - use --audit, "
                "the metadata sheet, or the audit comment field."
            )
            return False
        comment = str(self.audit_comment).strip().upper()
        if not AUDIT_COMMENT_RE.fullmatch(comment):
            logger.error(
                "Invalid rule audit comment %r; expected CHG#######, "
                "RITM#######, or INC########.",
                self.audit_comment,
            )
            return False
        self.audit_comment = comment
        return True

    def _ordered_object_keys(self, operation: str) -> List[str]:
        keys = [key for key in CREATION_ORDER if key in OBJECT_TYPES]
        keys.extend(key for key in OBJECT_TYPES if key not in keys)
        if operation == "delete":
            keys.reverse()
        return keys

    def _run_object_ops(
        self,
        operation: str,
        object_data: Dict,
        device_group_name: str,
        results: Dict[str, bool],
    ) -> bool:
        if operation == "move":
            logger.info(
                "The move operation applies to security rules only; "
                "skipping objects in '%s'.",
                device_group_name,
            )
            return True

        for object_key in self._ordered_object_keys(operation):
            if object_key not in object_data:
                continue

            _log_section(
                f"{_ACTION_WORDS[operation]} "
                f"{_OBJECT_LABELS.get(object_key, object_key)} "
                f"in '{device_group_name}'"
            )
            object_cls = OBJECT_TYPES[object_key]
            self.object_type = object_cls

            for record in object_data[object_key]:
                name = record.get("name")
                if not name:
                    logger.warning(
                        "Skipping %s entry without a name in '%s'",
                        object_key,
                        device_group_name,
                    )
                    continue

                try:
                    if operation == "create":
                        params = _coerce_record_fields(
                            object_key,
                            {
                                key: value
                                for key, value in record.items()
                                if key != "name"
                            },
                        )
                        success = self._upsert(object_cls, name, params)
                    elif operation == "delete":
                        success = self._delete_object(object_cls, name)
                    elif operation == "list":
                        existing = self._get_existing_object(object_cls, name)
                        success = existing is not None
                        if existing:
                            logger.info("%s", existing.about())
                    else:
                        success = False
                except Exception as exc:
                    logger.error(
                        "Error during %s of %s '%s': %s",
                        operation,
                        object_key,
                        name,
                        exc,
                    )
                    success = False

                results[f"{device_group_name}/{object_key}_{name}"] = success

        return True

    def _run_rule_ops(
        self,
        operation: str,
        object_data: Dict,
        device_group_name: str,
        results: Dict[str, bool],
    ) -> bool:
        present = [
            (key, RULEBASE_TYPES[key])
            for key in RULEBASE_TYPES
            if key in object_data
        ]
        if not present:
            return True

        if operation == "create" and not self._validate_audit_comment():
            return False

        for rulebase_key, rulebase_cls in present:
            self.rulebase = self._ensure_rulebase(self.scope, rulebase_cls)
            _log_section(
                f"{_ACTION_WORDS[operation]} security rules in "
                f"'{device_group_name}' ({rulebase_key})"
            )

            pending_moves: List[Tuple[str, Dict[str, Any], str]] = []

            for raw_rule in object_data[rulebase_key]:
                rule = _coerce_record_fields(rulebase_key, raw_rule)
                name = rule.get("name")
                if not name:
                    logger.warning(
                        "Skipping rule without a name in '%s'", device_group_name
                    )
                    continue

                move_params = rule.get("move") or {}
                if not isinstance(move_params, dict):
                    logger.warning(
                        "Ignoring non-mapping move parameters for rule '%s'", name
                    )
                    move_params = {}

                result_key = f"{device_group_name}/{rulebase_key}_{name}"

                if operation == "create":
                    rule_params = {
                        key: value
                        for key, value in rule.items()
                        if key != "move" and value is not None
                    }
                    success = self.create_or_update_rule(rule_params)
                    results[result_key] = success
                    if success and move_params:
                        pending_moves.append((name, move_params, result_key))
                elif operation == "delete":
                    results[result_key] = self.delete_rule(name)
                elif operation == "list":
                    results[result_key] = self.list_rule(name)
                elif operation == "move":
                    if not move_params:
                        logger.warning(
                            "Rule '%s' has no move parameters; skipping", name
                        )
                        results[result_key] = False
                        continue
                    results[result_key] = self.move_rule(name, move_params)
                else:
                    logger.error("Unsupported rule operation '%s'", operation)
                    results[result_key] = False

            for name, move_params, result_key in pending_moves:
                if not self.move_rule(name, move_params):
                    results[result_key] = False

        return True

    def _maybe_commit(self, results: Dict[str, bool]) -> None:
        failures = [name for name, ok in results.items() if ok is False]
        if not self.commit_changes:
            logger.info(
                "Updated candidate configuration. Changes not committed "
                "(--commit not set)."
            )
            return
        if failures:
            logger.warning(
                "Commit skipped because %d operation(s) failed: %s",
                len(failures),
                ", ".join(failures),
            )
            return

        logger.info("Committing changes...")
        admins = [self.username] if self.username else None
        try:
            commit_result = self.panorama.commit(admins=admins, sync=True)
        except Exception as exc:
            logger.error("Commit failed: %s", exc)
            results["commit"] = False
            return

        if commit_result is None:
            logger.info("No candidate configuration changes to commit.")
            return
        if isinstance(commit_result, dict) and commit_result.get("success") is False:
            logger.error(
                "Commit failed: %s",
                commit_result.get("messages")
                or commit_result.get("result")
                or "unknown error",
            )
            results["commit"] = False
            return
        logger.info("Commit completed successfully")

    def run_operation(
        self,
        operation: str,
        cfg_data: Dict[str, Any],
    ) -> Dict[str, bool]:
        objects_cfg = cfg_data.get("objects") or {}
        rules_cfg = cfg_data.get("rules") or {}
        op = OperationType.from_string(operation.strip().lower()).value
        results: Dict[str, bool] = {}

        problems = validate_config(cfg_data, op)
        if problems:
            for problem in problems:
                logger.error("Configuration error: %s", problem)
            results["validation"] = False
            return results

        has_rules = any(
            records for sections in rules_cfg.values() for records in sections.values()
        )
        if op == "create" and has_rules and not self._validate_audit_comment():
            results["validation"] = False
            return results

        if op == "delete":
            ordered_sections: List[
                Tuple[Dict[str, Dict[str, List[Dict]]], Callable[..., bool]]
            ] = [
                (rules_cfg, self._run_rule_ops),
                (objects_cfg, self._run_object_ops),
            ]
        else:
            ordered_sections = [
                (objects_cfg, self._run_object_ops),
                (rules_cfg, self._run_rule_ops),
            ]

        try:
            for section_cfg, runner in ordered_sections:
                for device_group_name, section_data in section_cfg.items():
                    if not self._set_scope(device_group_name):
                        logger.error(
                            "Skipping device group '%s' - scope could not be set",
                            device_group_name,
                        )
                        results[f"scope_{device_group_name}"] = False
                        continue
                    if not section_data:
                        continue
                    if not runner(op, section_data, device_group_name, results):
                        results[f"{device_group_name}/operation_aborted"] = False
                        return results

            if op in ("create", "delete", "move") and results:
                self._maybe_commit(results)

            return results

        except Exception as exc:
            logger.error(
                "Error while running operation '%s': %s",
                op,
                exc,
                exc_info=True,
            )
            results[f"operation_{op}_error"] = False
            return results


def parse_arguments(argv: Optional[List[str]] = None):
    class Password(argparse.Action):
        def __call__(self, parser, namespace, values, option_string):
            if values is None:
                values = getpass.getpass()
            setattr(namespace, self.dest, values)

    parser = argparse.ArgumentParser(
        description=(
            "Create, update, delete, list, and move Panorama objects and "
            "security rules."
        )
    )
    parser.add_argument(
        "--hostname", "-H", type=str,
        help="Panorama hostname or IP address (required unless --check)",
    )
    parser.add_argument(
        "--username", "-u", type=str,
        help="Panorama admin username",
    )
    parser.add_argument(
        "--file", "-f", type=str, required=True,
        help="Configuration file name (.xlsx Excel workbook or .json)",
    )
    parser.add_argument(
        "--operation", "-o",
        choices=["create", "delete", "move", "list"],
        nargs="?", const="list", default="list",
        help="Operation modes are create, delete, move, or list. Default: list",
    )

    auth = parser.add_mutually_exclusive_group(required=False)
    auth.add_argument(
        "--password", "-p", action=Password, nargs="?", dest="passwd",
        help="Panorama admin password",
    )
    auth.add_argument("--apikey", "-a", type=str, help="Panorama API key")

    parser.add_argument(
        "--audit", type=str,
        help="Rule audit comment (CHG#######, RITM#######, or INC########)",
    )
    parser.add_argument("--commit", action="store_true", help="Commit changes")
    parser.add_argument(
        "--check", action="store_true",
        help="Validate the configuration file offline for the selected "
             "operation (no Panorama connection or credentials required)",
    )
    parser.add_argument(
        "--config-dir", type=str, default=None,
        help="Directory containing config files (default: $PANOS_CONFIG_DIR "
             "or the current directory)",
    )
    parser.add_argument(
        "--vault-file", type=str,
        default=os.environ.get("PANOS_VAULT_FILE", "panos_secrets.bin"),
        help="Credential vault filename (default: $PANOS_VAULT_FILE)",
    )
    parser.add_argument(
        "--vault-dir", type=str,
        default=os.environ.get(
            "PANOS_VAULT_DIR", str(Path.home() / "python-project" / "secrets")
        ),
        help="Credential vault directory (default: $PANOS_VAULT_DIR)",
    )

    args = parser.parse_args(argv)
    if not args.check and not args.hostname:
        parser.error("--hostname/-H is required unless --check is used")
    return args


def _resolve_config_path(
    file_arg: str, config_dir_arg: Optional[str]
) -> Optional[Path]:
    path = Path(file_arg).expanduser()
    if path.is_absolute():
        return path if path.is_file() else None

    here = Path(__file__).resolve().parent
    directories: List[Path] = []
    if config_dir_arg:
        directories.append(Path(config_dir_arg).expanduser())
    env_dir = os.environ.get("PANOS_CONFIG_DIR")
    if env_dir:
        directories.append(Path(env_dir).expanduser())
    directories.extend(
        [Path.cwd(), here, here / "config", Path.cwd() / "config"]
    )

    seen = set()
    for directory in directories:
        candidate = (directory / path).resolve()
        if candidate in seen:
            continue
        seen.add(candidate)
        if candidate.is_file():
            return candidate
    return None


def _find_encryption_dir() -> Optional[Path]:
    here = Path(__file__).resolve()
    candidates: List[Path] = []
    env_dir = os.environ.get("PANOS_ENCRYPTION_DIR")
    if env_dir:
        candidates.append(Path(env_dir).expanduser())
    candidates.extend(here.parents)
    candidates.extend(
        [
            Path.cwd(),
            Path.home() / "python-project" / "modules",
            Path.home() / "python-project",
        ]
    )
    for candidate in candidates:
        if (candidate / "encryption.py").is_file():
            return candidate
    return None


def get_secret(vault, vaultpath, key_input: Optional[str] = None):
    try:
        from encryption import CredentialManager
    except ImportError:
        enc_dir = _find_encryption_dir()
        if enc_dir is None:
            raise RuntimeError(
                "Cannot import encryption.CredentialManager. Put encryption.py "
                "on PYTHONPATH or set PANOS_ENCRYPTION_DIR."
            ) from None
        if str(enc_dir) not in sys.path:
            sys.path.insert(0, str(enc_dir))
        try:
            from encryption import CredentialManager
        except ImportError as exc:
            raise RuntimeError(
                f"Found {enc_dir / 'encryption.py'} but could not import it: {exc}"
            ) from exc

    try:
        manager = CredentialManager(file_path=vaultpath, file_name=vault)
    except TypeError:  # older positional-only signature
        manager = CredentialManager(vaultpath, vault)
    return manager.decrypt(key_input)


def _print_config_summary(cfg_data: Dict[str, Any]) -> None:
    objects_cfg = cfg_data.get("objects") or {}
    rules_cfg = cfg_data.get("rules") or {}
    for device_group in sorted(set(objects_cfg) | set(rules_cfg)):
        parts = []
        for type_key, records in (objects_cfg.get(device_group) or {}).items():
            parts.append(f"{type_key}={len(records)}")
        for type_key, records in (rules_cfg.get(device_group) or {}).items():
            parts.append(f"{type_key}={len(records)}")
        logger.info("%s: %s", device_group, ", ".join(parts))


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_arguments(argv)

    filepath = _resolve_config_path(args.file, args.config_dir)
    if filepath is None:
        logger.error(
            "Configuration file not found: %s (looked in --config-dir, "
            "$PANOS_CONFIG_DIR, the current directory, and the script "
            "directory)",
            args.file,
        )
        return 1

    try:
        data = _load_config(filepath)
    except Exception as exc:
        logger.error("Failed to load configuration file '%s': %s", filepath, exc)
        return 1

    audit_comment = args.audit or data.get("audit_comment")

    if args.check:
        logger.info("Validating configuration: %s", filepath)
        _print_config_summary(data)
        problems = validate_config(data, args.operation)
        has_rules = any(
            records
            for sections in (data.get("rules") or {}).values()
            for records in sections.values()
        )
        if args.operation == "create" and has_rules:
            if not audit_comment:
                problems.append(
                    "rule creation requires an audit comment "
                    "(CHG#######, RITM#######, or INC########); provide "
                    "--audit or an audit_comment metadata entry"
                )
            elif not AUDIT_COMMENT_RE.fullmatch(
                str(audit_comment).strip().upper()
            ):
                problems.append(
                    f"audit comment {audit_comment!r} is invalid; expected "
                    "CHG#######, RITM#######, or INC########"
                )
        if problems:
            for problem in problems:
                logger.error("Configuration error: %s", problem)
            logger.error("%d configuration error(s) found.", len(problems))
            return 1
        logger.info("Configuration is valid.")
        return 0

    if not (data.get("objects") or data.get("rules")):
        load_errors = data.get("errors") or []
        if load_errors:
            for problem in load_errors:
                logger.error("Configuration error: %s", problem)
            return 1
        logger.info("Configuration contains no objects or rules, nothing to do.")
        return 0

    api_key = args.apikey
    username = args.username
    password = args.passwd
    vault = args.vault_file
    vault_path = Path(args.vault_dir)

    if not api_key and not username:
        try:
            api_key = get_secret(
                vault, vault_path, os.environ.get("PANOS_VAULT_KEY")
            ).get("pano_apikey")
        except Exception as exc:
            logger.error("Vault resolution failed: %s", exc)
            return 1
    if username and not password:
        try:
            password = get_secret(
                vault, vault_path, os.environ.get("PANOS_VAULT_KEY")
            ).get(username)
        except Exception as exc:
            logger.error("Vault resolution failed: %s", exc)
            return 1

    if not api_key and not (username and password):
        logger.error(
            "No credentials available. Supply --apikey, --username/--password, "
            "or a vault entry."
        )
        return 1

    try:
        manager = PanoramaManager(
            hostname=args.hostname,
            username=username,
            password=password,
            api_key=api_key,
            audit_comment=audit_comment,
            commit_changes=args.commit,
        )
    except Exception as exc:
        logger.error("Could not initialise PanoramaManager: %s", exc)
        return 1

    results = manager.run_operation(args.operation, data)

    logger.info("Operation results:")
    for item_name, success in results.items():
        logger.info("  %s %s", "OK" if success else "FAILED", item_name)

    failures = [name for name, ok in results.items() if ok is False]
    if failures:
        logger.error(
            "%d operation(s) failed out of %d.", len(failures), len(results)
        )
        return 1
    _log_section("All operations completed successfully!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
