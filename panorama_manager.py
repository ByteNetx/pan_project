#!/usr/bin/env python3
"""
Manage security rules and their referenced objects in Panorama device groups
using the pan-os-python SDK.

Configuration can be supplied either as an Excel workbook (.xlsx/.xlsm) or as
a JSON file (.json).

Excel format
------------
* Optional sheet named "metadata" (or "meta"): rows of key/value
  pairs in columns A/B. Supported keys: ``audit_comment``.
* One sheet per object type / rulebase. Sheet names are matched
  case-insensitively.
  Recognized types:
      address_object, address_group, service_object, service_group,
      url_category, external_dynamic_list, tag, application_tag,
      application_filter, application_group, pre-rulebase, post-rulebase
* Each sheet must have a header row with a ``location`` column and a
  ``name`` column; any other columns map to pan-os-python attribute names
  (case-insensitive).
* List-valued attributes are written as comma-separated strings and
  automatically split into Python lists.
* Boolean attributes (disabled, negate_source, negate_destination) accept
  true/false, yes/no, 1/0.
* Rule ``move`` parameters are provided as a JSON string in a ``move`` column,
  e.g. ``{"location": "before", "ref": "rule-name"}``.
"""

import argparse
import getpass
import json
import logging
import os
import re
import sys
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from panos.objects import (
    AddressGroup,
    AddressObject,
    CustomUrlCategory,
    Edl,
    ServiceGroup,
    ServiceObject,
    Tag,
    ApplicationTag,
    ApplicationFilter,
    ApplicationGroup
)
from panos.panorama import DeviceGroup, Panorama
from panos.policies import PostRulebase, PreRulebase, RuleAuditComment, SecurityRule

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)

AUDIT_COMMENT_RE = re.compile(r"^(CHG|RITM|INC)[0-9]{7,8}")

OBJECT_TYPES = {
    "address_object": AddressObject,
    "address_group": AddressGroup,
    "service_object": ServiceObject,
    "service_group": ServiceGroup,
    "url_category": CustomUrlCategory,
    "external_dynamic_list": Edl,
    "tag": Tag,
    "application_tag": ApplicationTag,
    "application_filter": ApplicationFilter,
    "application_group": ApplicationGroup
}

RULEBASE_TYPES = {
    "pre-rulebase": PreRulebase,
    "post-rulebase": PostRulebase,
}

LIST_FIELDS = {
    "address_object": {"tag"},
    "service_object": {"tag"},
    "address_group": {"static_value", "dynamic_value", "tag"},
    "service_group": {"value", "tag"},
    "url_category": {"url_value"},
    "external_dynamic_list": {"exceptions"},
    "application_tag": {"tags"},
    "application_filter": {
        "category",
        "subcategory",
        "technology",
        "risk",
        "tag"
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
    },
}

BOOLEAN_FIELDS = {"disabled", "negate_source", "negate_destination"}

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
    "application_groups": "application_group"
}

META_SHEET_NAMES = {"meta", "metadata"}

# Bottom-up creation order. Each entry depends only on entries before it.
# Deletion is the reverse of this list.
CREATION_ORDER = [
    # leaf objects
    "tag",
    "address_object",
    "service_object",
    "external_dynamic_list",
    "url_category",
    "application_tag",
    # objects that reference the leaves above
    "address_group",
    "service_group",
    "application_filter",
    "application_group",
    # rules reference everything above
    "pre-rulebase",
    "post-rulebase",
]


def _log_section(message: str) -> None:
    logger.info("=" * 60)
    logger.info(message)
    logger.info("=" * 60)


# Config loading
def _normalize_sheet_name(name: str) -> Optional[str]:
    key = name.strip().lower().replace("-", "_").replace(" ", "_")
    key = re.sub(r"_+", "_", key)
    return SHEET_NAME_ALIASES.get(key)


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


def _coerce_record_fields(object_key: str, record: Dict[str, Any]) -> Dict[str, Any]:
    result = dict(record)

    for field in LIST_FIELDS.get(object_key, set()):
        if field in result and isinstance(result[field], str):
            result[field] = [
                item.strip() for item in result[field].split(",") if item.strip()
            ]

    for field in BOOLEAN_FIELDS:
        if field in result and isinstance(result[field], str):
            result[field] = result[field].strip().lower() in ("true", "yes", "1")

    if "move" in result and isinstance(result["move"], str):
        try:
            result["move"] = json.loads(result["move"])
        except json.JSONDecodeError:
            logger.warning("Invalid JSON in 'move' column: %r", result["move"])
            result.pop("move")

    return result


def _load_config_from_excel(path: Path) -> Dict[str, Any]:
    try:
        from openpyxl import load_workbook
    except ImportError as exc:
        raise ImportError(
            "openpyxl is required to read Excel configs. Install with "
            "`pip install openpyxl`."
        ) from exc

    wb = load_workbook(path, data_only=True, read_only=True)
    cfg_data: Dict[str, Any] = {}
    audit_comment: Optional[str] = None

    try:
        for sheet_name in wb.sheetnames:
            if sheet_name.strip().lower() in META_SHEET_NAMES:
                ws = wb[sheet_name]
                for row in ws.iter_rows(values_only=True):
                    if not row or row[0] is None:
                        continue
                    key = str(row[0]).strip().lower()
                    val = _clean_cell(row[1]) if len(row) > 1 else None
                    if key == "audit_comment" and val:
                        audit_comment = str(val)
                break

        for sheet_name in wb.sheetnames:
            if sheet_name.strip().lower() in META_SHEET_NAMES:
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
                str(h).strip().lower() if h is not None else ""
                for h in header_row
            ]
            header_idx = {h: i for i, h in enumerate(headers) if h}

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
                for h, idx in header_idx.items():
                    if idx >= len(row):
                        continue
                    cleaned = _clean_cell(row[idx])
                    if cleaned is None or cleaned == "":
                        continue
                    record[h] = cleaned

                device_group = record.pop("location", None)
                if not device_group:
                    logger.warning(
                        "Row without location on sheet '%s', skipping",
                        sheet_name,
                    )
                    continue

                if not record.get("name"):
                    logger.warning(
                        "Row without a name on sheet '%s', skipping", sheet_name
                    )
                    continue

                device_group = str(device_group).strip()
                record = _coerce_record_fields(object_key, record)

                cfg_data.setdefault(device_group, {}).setdefault(
                    object_key, []
                ).append(record)
    finally:
        wb.close()

    if audit_comment:
        cfg_data["audit_comment"] = audit_comment

    return cfg_data


def _load_config_from_json(path: Path) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def _split_config(data: Dict[str, Any]) -> Dict[str, Any]:
    """Split a flat {dg: {type: [...]}} config into objects/rules sections.

    Returns:
        {
            "objects": {dg: {object_key: [records]}},
            "rules":   {dg: {rulebase_key: [records]}},
            "audit_comment": <str or None>,
        }
    """
    audit_comment = data.get("audit_comment")
    objects_cfg: Dict[str, Dict[str, List[Dict]]] = {}
    rules_cfg: Dict[str, Dict[str, List[Dict]]] = {}

    for dg, type_map in data.items():
        if dg == "audit_comment":
            continue
        if not isinstance(type_map, dict):
            logger.warning("Config entry '%s' is not a mapping, skipping", dg)
            continue
        for type_key, records in type_map.items():
            if not isinstance(records, list):
                logger.warning(
                    "Config entry '%s.%s' is not a list, skipping", dg, type_key
                )
                continue
            if type_key in RULEBASE_TYPES:
                rules_cfg.setdefault(dg, {})[type_key] = records
            elif type_key in OBJECT_TYPES:
                objects_cfg.setdefault(dg, {})[type_key] = records
            else:
                logger.warning(
                    "Unknown config key '%s' under device group '%s', ignoring",
                    type_key, dg,
                )

    return {
        "objects": objects_cfg,
        "rules": rules_cfg,
        "audit_comment": audit_comment,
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
            )


class ObjectType(Enum):
    ADDRESS = "address_object"
    ADDRESS_GROUP = "address_group"
    SERVICE = "service_object"
    SERVICE_GROUP = "service_group"
    URL_CATEGORY = "url_category"
    EDL = "external_dynamic_list"
    TAG = "tag"
    APPLICATION_TAG = "application_tag"
    APPLICATION_FILTER = "application_filter"
    APPLICATION_GROUP = "application_group"

    @classmethod
    def from_string(cls, value: str) -> "ObjectType":
        try:
            return cls(value.lower())
        except ValueError:
            raise ValueError(f"Invalid object type: {value}.")


class RuleType(Enum):
    PRE_RULE = "pre-rulebase"
    POST_RULE = "post-rulebase"

    @classmethod
    def from_string(cls, value: str) -> "RuleType":
        try:
            return cls(value.lower())
        except ValueError:
            raise ValueError(
                f"Invalid rulebase type: {value}. "
                "Must be 'pre-rulebase' or 'post-rulebase'"
            )


class PanoramaManager:
    """Manage security rules and objects in a Panorama rulebase."""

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

        # Caches: one API refresh per object type / rulebase / device-group list,
        # instead of one refresh per object or rule.
        self._device_groups = None
        self._object_cache = {}
        self._rule_cache = {}
        self._scope_name = None

        if api_key:
            self.panorama = Panorama(hostname, api_key=api_key)
        elif username and password:
            self.panorama = Panorama(
                hostname, api_username=username, api_password=password
            )
        else:
            raise ValueError("Either api_key or username/password must be provided")

    def _get_device_group(self, device_group_name: str) -> Optional[DeviceGroup]:
        if self._device_groups is None:
            self._device_groups = list(DeviceGroup.refreshall(self.panorama))
        for dg in self._device_groups:
            if dg.name == device_group_name:
                return dg
        return None

    def _get_existing_object(self, object_type: type, name: str):
        cache = self._object_cache.get(object_type)
        if cache is None:
            cache = {
                obj.name: obj
                for obj in object_type.refreshall(self.scope)
                if obj.name is not None
            }
            self._object_cache[object_type] = cache
        return cache.get(name)

    def _get_existing_rule(self, rule_name: str) -> Optional[SecurityRule]:
        if self.rulebase is None:
            return None
        cache_key = id(self.rulebase)
        cache = self._rule_cache.get(cache_key)
        if cache is None:
            if self.rulebase.parent is None:
                self.scope.add(self.rulebase)
            cache = {
                rule.name: rule for rule in SecurityRule.refreshall(self.rulebase)
            }
            self._rule_cache[cache_key] = cache
        return cache.get(rule_name)

    def _set_scope(self, device_group_name: str) -> bool:
        scope_name = device_group_name.strip()
        scope_key = "shared" if scope_name.lower() == "shared" else scope_name
        if self.scope is not None and self._scope_name == scope_key:
            return True

        self.scope = None
        self.rulebase = None
        self._scope_name = scope_key
        self._object_cache.clear()
        self._rule_cache.clear()

        if scope_key == "shared":
            self.scope = self.panorama
            return True
        device_group = self._get_device_group(scope_name)
        if not device_group:
            logger.warning("Error: device group '%s' does not exist", device_group_name)
            return False
        self.scope = device_group
        return True

    def _upsert(self, object_type: type, name: str, params: Dict) -> bool:
        try:
            existing = self._get_existing_object(object_type, name)
            if existing:
                logger.info(
                    f"{object_type.__name__} '{name}' already exists, updating..."
                )
                for key, value in params.items():
                    if hasattr(existing, key):
                        setattr(existing, key, value)
                existing.apply()
                return bool(existing)

            logger.info(f"{object_type.__name__} '{name}' does not exist, creating...")
            new_obj = object_type(name=name, **params)
            self.scope.add(new_obj)
            new_obj.create()
            self._object_cache.setdefault(object_type, {})[name] = new_obj
            return bool(new_obj)
        except Exception as e:
            logger.error(f"Error managing {object_type.__name__} '{name}': {e}")
            return False

    def _delete_object(self, object_type: type, name: str) -> bool:
        try:
            existing = self._get_existing_object(object_type, name)
            if existing:
                existing.delete()
                self._object_cache.get(object_type, {}).pop(name, None)
                logger.info(f"Deleted {object_type.__name__} '{name}'")
                return True
            logger.warning(f"{object_type.__name__} '{name}' not found")
            return False
        except Exception as e:
            logger.error(f"Error deleting {object_type.__name__} '{name}': {e}")
            return False


    def create_or_update_rule(self, rule_params: Dict) -> bool:
        rule_name = rule_params.get("name")
        existing_rule = self._get_existing_rule(rule_name)

        try:
            if existing_rule:
                logger.info(f"Rule '{rule_name}' already exists, updating...")
                for key, value in rule_params.items():
                    if key != "name" and hasattr(existing_rule, key):
                        setattr(existing_rule, key, value)
                existing_rule.apply()
                RuleAuditComment(existing_rule).update(self.audit_comment)
                logger.info(f"Rule '{rule_name}' updated successfully.")
                return True

            logger.info(f"Rule '{rule_name}' does not exist, creating...")
            new_rule = SecurityRule(**rule_params)
            self.rulebase.add(new_rule)
            new_rule.create()
            self._rule_cache.setdefault(id(self.rulebase), {})[rule_name] = new_rule
            RuleAuditComment(new_rule).update(self.audit_comment)
            logger.info(f"Rule '{rule_name}' created successfully.")
            return True
        except Exception as e:
            logger.error(f"Failed to upsert rule '{rule_name}': {e}")
            return False

    def move_rule(self, rule_name: str, move_params: Dict) -> bool:
        existing_rule = self._get_existing_rule(rule_name)
        if not existing_rule:
            logger.warning(f"Rule '{rule_name}' does not exist.")
            return False
        try:
            existing_rule.move(**move_params)
            logger.info(f"Rule '{rule_name}' moved successfully.")
            return True
        except Exception as e:
            logger.error(f"Failed to move rule '{rule_name}': {e}")
            return False

    def delete_rule(self, rule_name: str) -> bool:
        existing_rule = self._get_existing_rule(rule_name)
        if not existing_rule:
            logger.warning(f"Rule '{rule_name}' does not exist.")
            return False
        try:
            existing_rule.delete()
            if self.rulebase is not None:
                self._rule_cache.get(id(self.rulebase), {}).pop(rule_name, None)
            logger.info(f"Rule '{rule_name}' deleted successfully.")
            return True
        except Exception as e:
            logger.error(f"Failed to delete rule '{rule_name}': {e}")
            return False

    def list_rule(self, rule_name: str) -> bool:
        existing_rule = self._get_existing_rule(rule_name)
        if existing_rule:
            logger.info(existing_rule.about())
            return True
        return False

    def _validate_audit_comment(self) -> bool:
        if not self.audit_comment:
            logger.warning("Missing rule audit comment")
            return False
        if not AUDIT_COMMENT_RE.fullmatch(self.audit_comment):
            logger.warning("Invalid rule audit comment")
            return False
        return True

    def _ordered_object_keys(self, operation: str) -> List[str]:
        keys = [k for k in CREATION_ORDER if k in OBJECT_TYPES]
        keys.extend(k for k in OBJECT_TYPES if k not in keys)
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
        for object_key in self._ordered_object_keys(operation):
            if object_key not in object_data:
                continue

            object_cls = OBJECT_TYPES[object_key]
            _log_section(
                f"{operation.capitalize()}ing {object_key}s in '{device_group_name}'"
            )
            self.object_type = object_cls

            for obj in object_data[object_key]:
                name = obj.get("name")
                if not name:
                    continue

                if operation == "create":
                    params = _coerce_record_fields(
                        object_key,
                        {k: v for k, v in obj.items() if k != "name"},
                    )
                    success = self._upsert(object_cls, name, params)
                elif operation == "delete":
                    success = self._delete_object(object_cls, name)
                elif operation == "list":
                    existing = self._get_existing_object(object_cls, name)
                    success = existing is not None
                    if existing:
                        logger.info(existing.about())
                else:
                    continue

                results[f"{object_key}_{name}"] = success

        return True

    def _run_rule_ops(
        self,
        operation: str,
        object_data: Dict,
        device_group_name: str,
        results: Dict[str, bool],
    ) -> bool:
        present = [(k, RULEBASE_TYPES[k]) for k in RULEBASE_TYPES if k in object_data]
        if not present:
            return True

        if operation == "create" and not self._validate_audit_comment():
            return False

        for rulebase_key, rulebase_cls in present:
            self.rulebase = rulebase_cls()
            _log_section(
                f"{operation.capitalize()}ing rules in '{device_group_name}'"
            )

            for rule in object_data[rulebase_key]:
                name = rule.get("name")
                if not name:
                    continue
                move_params = rule.get("move", {})

                if operation == "create":
                    rule_params = {k: v for k, v in rule.items() if k != "move" and v}
                    success = self.create_or_update_rule(rule_params)
                    if move_params:
                        success = self.move_rule(name, move_params)
                elif operation == "delete":
                    success = self.delete_rule(name)
                elif operation == "list":
                    success = self.list_rule(name)
                elif operation == "move":
                    if not move_params:
                        continue
                    success = self.move_rule(name, move_params)
                else:
                    continue

                results[f"{rulebase_key}_{name}"] = success

        return True

    def _maybe_commit(self, results: Dict[str, bool]) -> None:
        failures = [k for k, v in results.items() if v is False]
        if self.commit_changes and not failures:
            logger.info("Committing changes...")
            admins = [self.username] if self.username else None
            self.panorama.commit(admins=admins, sync=True)
            logger.info("Commit completed successfully")
        else:
            logger.info("Updated candidate configuration. Changes not committed")

    def run_operation(
        self,
        operation: str,
        cfg_data: Dict[str, Any],
    ) -> Dict[str, bool]:
        objects_cfg = cfg_data.get("objects") or {}
        rules_cfg = cfg_data.get("rules") or {}
        op = OperationType.from_string(operation.strip().lower()).value
        results: Dict[str, bool] = {}

        if op == "delete":
            ordered_sections: List[
                tuple[Dict[str, Dict[str, List[Dict]]], Callable[..., bool]]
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
                            "Skipping device group '%s' — scope could not be set",
                            device_group_name,
                        )
                        results[f"scope_{device_group_name}"] = False
                        continue
                    if not section_data:
                        continue
                    if not runner(op, section_data, device_group_name, results):
                        return results

            if op in ("create", "delete", "move") and results:
                self._maybe_commit(results)

            return results

        except Exception as e:
            logger.error("Error in object operation: %s", e, exc_info=True)
            return results


def parse_arguments():
    class Password(argparse.Action):
        def __call__(self, parser, namespace, values, option_string):
            if values is None:
                values = getpass.getpass()
            setattr(namespace, self.dest, values)

    parser = argparse.ArgumentParser(
        description="Arguments to run PanoramaManager script"
    )
    parser.add_argument(
        "--hostname", "-H", required=True,
        help="Panorama hostname or IP address",
    )
    parser.add_argument(
        "--username", "-u", type=str,
        help="Panorama admin username",
    )
    parser.add_argument(
        "--file", "-f", type=str, required=True,
        help="Configuration file path or name (.xlsx/.xlsm/.json). "
    )
    parser.add_argument(
        "--config_dir", type=str,
        default=os.environ.get(
            "CONFIG_DIR", str(Path.cwd() / "config")
        ),
        help="Configuration directory (default: $CONFIG_DIR or "
             "./config)",
    )
    parser.add_argument(
        "--operation", "-o",
        choices=["create", "delete", "move", "list"],
        nargs="?", const="list", default="list",
        help="Operation modes are create, delete, move, or list. Default to 'list'",
    )
    parser.add_argument("--audit", type=str, help="Rule audit comments")
    parser.add_argument("--commit", action="store_true", help="Commit changes")
    parser.add_argument(
        "--vault_file", type=str,
        default=os.environ.get("PANOS_VAULT_FILE", "panos_secrets.bin"),
        help="Credential vault filename (default: $PANOS_VAULT_FILE or "
             "panos_secrets.bin)",
    )
    parser.add_argument(
        "--vault_dir", type=str,
        default=os.environ.get(
            "PANOS_VAULT_DIR", str(Path.home() / "python-project" / "secrets")
        ),
        help="Credential vault directory (default: $PANOS_VAULT_DIR or "
             "~/python-project/secrets)",
    )

    auth = parser.add_mutually_exclusive_group(required=False)
    auth.add_argument(
        "--password", "-p", action=Password, nargs="?", dest="passwd",
        help="Panorama admin password",
    )
    auth.add_argument("--apikey", "-a", type=str, help="Panorama API key")

    return parser.parse_args()


def get_secret(vaultpath, vault, key_input: Optional[str] = None):
    try:
        from encryption import CredentialManager
    except ImportError:
        logger.error("Failed to import encryption.CredentialManager")
        sys.exit(1)

    try:
        manager = CredentialManager(file_path=vaultpath, file_name=vault)
        return manager.decrypt(key_input)
    except TypeError:
        logger.error(
            "Failed to decrypt credentials. Check vault path, vault name "
            "and decryption key."
        )
        sys.exit(1)


def main():
    args = parse_arguments()

    PANORAMA_HOST = args.hostname
    API_KEY = args.apikey
    USERNAME = args.username
    PASSWORD = args.passwd
    OPERATION = args.operation
    AUDIT_COMMENT = args.audit or None
    COMMIT = args.commit
    VAULT_FILE = args.vault_file
    VAULT_PATH = Path(args.vault_dir).expanduser()

    filepath = Path(f"{args.config_dir}/{args.file}")
    if not filepath.is_file():
        logger.error(
            "Configuration file not found: %s (searched --config-dir, "
            "$CONFIG_DIR, cwd, and script directory)",
            args.file,
        )
        sys.exit(1)

    try:
        data = _load_config(filepath)
    except Exception as e:
        logger.error(f"Failed to load configuration file '{filepath}': {e}")
        sys.exit(1)

    if not (data.get("objects") or data.get("rules")):
        logger.info("Configuration contains no objects or rules, nothing to do.")
        sys.exit(0)

    if not AUDIT_COMMENT:
        AUDIT_COMMENT = data.get("audit_comment")

    if not API_KEY and not USERNAME:
        API_KEY = get_secret(VAULT_PATH, VAULT_FILE, os.environ.get("DECRYPTION_KEY")).get("pano_apikey")
    if USERNAME and not PASSWORD:
        PASSWORD = get_secret(VAULT_PATH, VAULT_FILE, os.environ.get("DECRYPTION_KEY")).get(USERNAME)

    manager = PanoramaManager(
        hostname=PANORAMA_HOST,
        username=USERNAME,
        password=PASSWORD,
        api_key=API_KEY,
        audit_comment=AUDIT_COMMENT,
        commit_changes=COMMIT,
    )

    results = manager.run_operation(OPERATION, data)

    logger.info("Operation results:")
    for obj_name, success in results.items():
        logger.info(f"  {'✓' if success else '✗'} {obj_name}")

    _log_section("Operations completed successfully!")


if __name__ == "__main__":
    main()
