#!/usr/bin/env python3
"""Manage Panorama objects and security rules from Excel or JSON.

Sections: address_object, address_group, service_object, service_group,
url_category, external_dynamic_list, tag, application_tag, application_filter,
application_group, pre-rulebase, post-rulebase.

Excel: one sheet per section with ``location`` and ``name`` columns.
JSON: flat ``{device_group: {section: [records]}}``.  Lists are comma
separated; booleans accept yes/no/true/false/1/0; rule moves use a JSON
``move`` column or ``move_location``/``move_ref``.  Security profiles are not
managed; rules may reference existing profiles through native SDK fields.
"""

import argparse
import getpass
import json
import logging
import os
import re
import sys
from functools import lru_cache
from pathlib import Path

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
log = logging.getLogger("panorama_manager")

AUDIT_RE = re.compile(r"^(CHG[0-9]{7}|RITM[0-9]{7}|INC[0-9]{8})$")
META_SHEETS = {"meta", "metadata"}

OBJECTS = {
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
RULEBASES = {"pre-rulebase": PreRulebase, "post-rulebase": PostRulebase}

LIST_FIELDS = {
    "address_object": {"tag"},
    "address_group": {"static_value", "tag"},
    "service_object": {"tag"},
    "service_group": {"value", "tag"},
    "url_category": {"url_value"},
    "external_dynamic_list": {"exceptions"},
    "application_tag": {"tags"},
    "application_filter": {"category", "subcategory", "technology", "risk", "tag"},
    "application_group": {"value", "tag"},
    "pre-rulebase": {
        "source", "destination", "source_hip", "destination_hip", "application",
        "service", "category", "source_user", "hip_profiles", "fromzone",
        "tozone", "tag", "target", "source_devices", "destination_devices",
    },
}
LIST_FIELDS["post-rulebase"] = LIST_FIELDS["pre-rulebase"]

BOOL_FIELDS = {
    "disabled", "negate_source", "negate_destination", "negate_target",
    "log_start", "log_end", "icmp_unreachable",
    "disable_server_response_inspection", "expand_domain",
}

RULE_ALIASES = {
    "rule_name": "name",
    "from_zone": "fromzone", "from": "fromzone", "source_zone": "fromzone",
    "to_zone": "tozone", "to": "tozone", "destination_zone": "tozone",
    "source_address": "source", "source_addresses": "source", "src": "source",
    "destination_address": "destination", "destination_addresses": "destination",
    "dst": "destination",
    "url_category": "category",
    "source_users": "source_user", "user": "source_user",
    "applications": "application", "app": "application",
    "services": "service",
    "log_forwarding": "log_setting",
    "log_forwarding_profile": "log_setting",
    "tags": "tag",
}

ALIASES = {
    "address_object": {
        "ip_address": "value", "address": "value", "address_value": "value",
    },
    "address_group": {
        "member_names": "static_value", "members": "static_value",
        "members_list": "static_value", "static_members": "static_value",
        "filter_criteria": "dynamic_value", "dynamic_filter": "dynamic_value",
    },
    "service_object": {
        "port": "destination_port", "destination": "destination_port",
        "dst_port": "destination_port",
    },
    "service_group": {"members": "value", "services": "value"},
    "url_category": {
        "value": "url_value", "url_list": "url_value", "urls": "url_value",
        "members": "url_value",
    },
    "external_dynamic_list": {
        "url": "source", "type": "edl_type", "list_type": "edl_type",
    },
    "application_tag": {"value": "tags"},
    "application_group": {"members": "value"},
    "pre-rulebase": RULE_ALIASES,
    "post-rulebase": RULE_ALIASES,
}

SHEET_ALIASES = {
    "address": "address_object", "addresses": "address_object",
    "address_groups": "address_group",
    "service": "service_object", "services": "service_object",
    "service_groups": "service_group",
    "url_categories": "url_category", "custom_url_category": "url_category",
    "edl": "external_dynamic_list", "edls": "external_dynamic_list",
    "tags": "tag",
    "application_tags": "application_tag",
    "application_filters": "application_filter",
    "application_groups": "application_group",
    "pre": "pre-rulebase", "pre_rules": "pre-rulebase",
    "pre_rulebase": "pre-rulebase",
    "post": "post-rulebase", "post_rules": "post-rulebase",
    "post_rulebase": "post-rulebase",
}

ORDER = [
    "tag", "address_object", "service_object", "external_dynamic_list",
    "url_category", "application_tag", "address_group", "service_group",
    "application_filter", "application_group", "pre-rulebase", "post-rulebase",
]
OP_WORDS = {"create": "Creating", "delete": "Deleting", "list": "Listing",
            "move": "Moving"}


def _norm(value):
    key = str(value).strip().lower().replace("-", "_")
    key = re.sub(r"\s+", "_", key)
    return re.sub(r"_+", "_", key).strip("_")


def _section(name):
    key = _norm(name)
    if key in OBJECTS or key in RULEBASES:
        return key
    return SHEET_ALIASES.get(key)


def _clean(value):
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return str(int(value)) if isinstance(value, float) and value.is_integer() else str(value)
    if isinstance(value, str):
        return value.strip() or None
    return value


def _bool(value):
    if isinstance(value, bool):
        return value, True
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value), True
    if isinstance(value, str):
        text = value.strip().lower()
        if text in ("true", "yes", "y", "1", "on"):
            return True, True
        if text in ("false", "no", "n", "0", "off"):
            return False, True
    return None, False


@lru_cache(maxsize=None)
def _known_params(cls):
    try:
        params = getattr(cls(), "_params", None)
    except Exception:
        return None
    return frozenset(p.name for p in params) | {"name"} if params else None


def _filter_params(cls, params, name=""):
    known = _known_params(cls)
    if known is None:
        return params
    unknown = sorted(set(params) - known)
    if unknown:
        log.warning("Ignoring unsupported field(s) for %s '%s': %s",
                    cls.__name__, name, ", ".join(unknown))
    return {key: value for key, value in params.items() if key in known}


def _coerce(section, record):
    aliases = ALIASES.get(section, {})
    result = {}
    for raw_key, value in record.items():
        key = _norm(raw_key)
        result[aliases.get(key, key)] = value

    if section in RULEBASES:
        location = result.pop("move_location", None)
        ref = result.pop("move_ref", None)
        if location and "move" not in result:
            result["move"] = {"location": str(location).strip().lower()}
            if ref:
                result["move"]["ref"] = str(ref).strip()

        if "move" in result:
            move = result["move"]
            if isinstance(move, str):
                try:
                    move = json.loads(move)
                except json.JSONDecodeError:
                    log.warning("Invalid JSON in 'move': %r", result["move"])
                    move = None
            if isinstance(move, dict):
                move = {k: move[k] for k in ("location", "ref") if k in move}
                move["location"] = str(move.get("location", "")).strip().lower()
                if move["location"] not in ("before", "after", "top", "bottom"):
                    log.warning("Invalid move location %r", move.get("location"))
                    move = None
                elif move["location"] in ("before", "after") and not move.get("ref"):
                    log.warning("A '%s' move requires a ref", move["location"])
                    move = None
                elif move.get("ref"):
                    move["ref"] = str(move["ref"]).strip()
            else:
                log.warning("The 'move' value must be an object, got %r", move)
                move = None
            if move is None:
                result.pop("move", None)
            else:
                result["move"] = move

    for field in LIST_FIELDS.get(section, ()):
        value = result.get(field)
        if isinstance(value, str):
            result[field] = [v.strip() for v in value.split(",") if v.strip()]

    for field in BOOL_FIELDS:
        if field not in result:
            continue
        parsed, ok = _bool(result[field])
        if ok:
            result[field] = parsed
        else:
            log.warning("Ignoring non-boolean value %r for '%s' on %s '%s'",
                        result[field], field, section, result.get("name", ""))
            result.pop(field)
    return result


def _load_excel(path):
    try:
        from openpyxl import load_workbook
    except ImportError as exc:
        raise RuntimeError("openpyxl is required to read Excel configs") from exc

    workbook = load_workbook(path, data_only=True, read_only=True)
    data = {}
    try:
        for sheet in workbook.worksheets:
            if _norm(sheet.title) in META_SHEETS:
                for row in sheet.iter_rows(values_only=True):
                    if row and row[0] is not None:
                        if _norm(row[0]) == "audit_comment" and len(row) > 1 and row[1]:
                            data["audit_comment"] = str(row[1]).strip()
                continue

            section = _section(sheet.title)
            if section is None:
                log.warning("Skipping unrecognized sheet: %s", sheet.title)
                continue

            rows = sheet.iter_rows(values_only=True)
            try:
                headers = [_norm(h) if h is not None else "" for h in next(rows)]
            except StopIteration:
                continue
            if "location" not in headers or "name" not in headers:
                log.warning("Sheet '%s' needs location and name columns", sheet.title)
                continue

            for row in rows:
                record = {}
                for header, value in zip(headers, row):
                    cleaned = _clean(value)
                    if header and cleaned is not None:
                        record[header] = cleaned
                device_group = record.pop("location", None)
                if not device_group or not record.get("name"):
                    log.warning("Skipping row without location/name on '%s'", sheet.title)
                    continue
                data.setdefault(str(device_group).strip(), {}).setdefault(
                    section, []
                ).append(record)
    finally:
        workbook.close()
    return data


def _load(path):
    suffix = path.suffix.lower()
    if suffix in (".xlsx", ".xlsm", ".xltx", ".xltm"):
        raw = _load_excel(path)
    elif suffix == ".json":
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
    else:
        raise ValueError(
            f"Unsupported file '{path.name}'; expected .xlsx/.xlsm or .json"
        )
    if not isinstance(raw, dict):
        raise ValueError("the JSON configuration must be a top-level object")

    objects, rules, errors = {}, {}, []
    for device_group, sections in raw.items():
        if device_group in ("audit_comment", "commit"):
            continue
        if not isinstance(sections, dict):
            errors.append(f"{device_group}: expected a mapping of sections")
            continue
        for raw_key, records in sections.items():
            section = _section(raw_key)
            if section is None:
                log.warning("Unknown section '%s' under '%s'", raw_key, device_group)
                continue
            if not isinstance(records, list):
                errors.append(f"{device_group}.{raw_key}: expected a list")
                continue
            bucket = rules if section in RULEBASES else objects
            target = bucket.setdefault(device_group, {}).setdefault(section, [])
            for record in records:
                if not isinstance(record, dict):
                    errors.append(f"{device_group}.{raw_key}: record is not an object")
                    continue
                target.append(_coerce(section, record))

    return {
        "objects": objects,
        "rules": rules,
        "audit_comment": raw.get("audit_comment"),
        "errors": errors,
    }


class PanoramaManager:
    def __init__(self, hostname, username=None, password=None, api_key=None,
                 audit_comment=None, commit_changes=False, **kwargs):
        self.username = username
        self.audit_comment = audit_comment
        self.commit_changes = commit_changes
        self.scope = None
        self.rulebase = None
        self._device_groups = None
        self._object_cache = {}
        self._rule_cache = {}

        if api_key:
            self.panorama = Panorama(hostname, api_key=api_key)
        elif username and password:
            self.panorama = Panorama(
                hostname, api_username=username, api_password=password
            )
        else:
            raise ValueError("Either api_key or username/password is required")


    def _set_scope(self, device_group):
        self.scope = None
        self.rulebase = None
        self._object_cache.clear()
        self._rule_cache.clear()

        if device_group.strip().lower() == "shared":
            self.scope = self.panorama
            return True

        if self._device_groups is None:
            self._device_groups = list(DeviceGroup.refreshall(self.panorama))
        for dg in self._device_groups:
            if dg.name == device_group:
                self.scope = dg
                return True
        log.warning("Device group '%s' not found", device_group)
        return False

    @staticmethod
    def _ensure_rulebase(parent, rulebase_cls):
        for child in getattr(parent, "children", []):
            if isinstance(child, rulebase_cls):
                return child
        return parent.add(rulebase_cls())

    def _existing(self, cls, name):
        cache = self._object_cache.get(cls)
        if cache is None:
            cache = {obj.name: obj for obj in cls.refreshall(self.scope) if obj.name}
            self._object_cache[cls] = cache
        return cache.get(name)


    def _upsert(self, cls, name, params):
        try:
            params = _filter_params(cls, params, name)
            obj = self._existing(cls, name)
            if obj:
                log.info("%s '%s' already exists, updating", cls.__name__, name)
                for key, value in params.items():
                    setattr(obj, key, value)
                obj.apply()
            else:
                log.info("%s '%s' does not exist, creating", cls.__name__, name)
                obj = cls(name=name, **params)
                self.scope.add(obj)
                obj.create()
            self._object_cache.setdefault(cls, {})[name] = obj
            return True
        except Exception as exc:
            log.error("Error managing %s '%s': %s", cls.__name__, name, exc)
            return False

    def _delete_object(self, cls, name):
        try:
            obj = self._existing(cls, name)
            if not obj:
                log.warning("%s '%s' not found", cls.__name__, name)
                return False
            obj.delete()
            self._object_cache.get(cls, {}).pop(name, None)
            log.info("Deleted %s '%s'", cls.__name__, name)
            return True
        except Exception as exc:
            log.error("Error deleting %s '%s': %s", cls.__name__, name, exc)
            return False

    def _object_ops(self, operation, data, device_group, results):
        if operation == "move":
            log.info("The move operation applies to rules only; skipping objects")
            return True

        keys = [key for key in ORDER if key in OBJECTS]
        if operation == "delete":
            keys.reverse()

        for key in keys:
            if key not in data:
                continue
            log.info("%s %s in '%s'", OP_WORDS[operation], key, device_group)
            cls = OBJECTS[key]
            for record in data[key]:
                name = record.get("name")
                if not name:
                    continue
                try:
                    if operation == "create":
                        params = {k: v for k, v in record.items() if k != "name"}
                        ok = self._upsert(cls, name, params)
                    elif operation == "delete":
                        ok = self._delete_object(cls, name)
                    else:
                        obj = self._existing(cls, name)
                        ok = obj is not None
                        if obj:
                            log.info("%s", obj.about())
                except Exception as exc:
                    log.error("Error during %s of %s '%s': %s",
                              operation, key, name, exc)
                    ok = False
                results[f"{device_group}/{key}_{name}"] = ok
        return True


    def _existing_rule(self, name):
        if self.rulebase is None:
            return None
        cache = self._rule_cache.get(id(self.rulebase))
        if cache is None:
            cache = {rule.name: rule for rule in SecurityRule.refreshall(self.rulebase)}
            self._rule_cache[id(self.rulebase)] = cache
        return cache.get(name)

    def _upsert_rule(self, params):
        name = params.get("name")
        if not name:
            return False
        params = _filter_params(
            SecurityRule, {k: v for k, v in params.items() if k != "name"}, name
        )
        try:
            rule = self._existing_rule(name)
            if rule:
                log.info("Rule '%s' already exists, updating", name)
                for key, value in params.items():
                    setattr(rule, key, value)
                rule.apply()
            else:
                log.info("Rule '%s' does not exist, creating", name)
                rule = SecurityRule(name=name, **params)
                self.rulebase.add(rule)
                rule.create()
            self._rule_cache.setdefault(id(self.rulebase), {})[name] = rule
            if self.audit_comment:
                RuleAuditComment(rule).update(self.audit_comment)
            return True
        except Exception as exc:
            log.error("Failed to upsert rule '%s': %s", name, exc)
            return False

    def _move_rule(self, name, move):
        try:
            rule = self._existing_rule(name)
            if not rule:
                log.warning("Rule '%s' does not exist", name)
                return False
            rule.move(**move)
            log.info("Rule '%s' moved", name)
            return True
        except Exception as exc:
            log.error("Failed to move rule '%s': %s", name, exc)
            return False

    def _delete_rule(self, name):
        try:
            rule = self._existing_rule(name)
            if not rule:
                log.warning("Rule '%s' does not exist", name)
                return False
            rule.delete()
            self._rule_cache.get(id(self.rulebase), {}).pop(name, None)
            log.info("Deleted rule '%s'", name)
            return True
        except Exception as exc:
            log.error("Failed to delete rule '%s': %s", name, exc)
            return False

    def _list_rule(self, name):
        rule = self._existing_rule(name)
        if rule:
            log.info("%s", rule.about())
            return True
        log.warning("Rule '%s' does not exist", name)
        return False

    def _rule_ops(self, operation, data, device_group, results):
        if operation == "create" and not self._check_audit():
            return False

        for rulebase_key in [k for k in RULEBASES if k in data]:
            self.rulebase = self._ensure_rulebase(
                self.scope, RULEBASES[rulebase_key]
            )
            log.info("%s security rules in '%s' (%s)",
                     OP_WORDS[operation], device_group, rulebase_key)
            pending_moves = []

            for rule in data[rulebase_key]:
                name = rule.get("name")
                if not name:
                    continue
                move = rule.get("move")
                result_key = f"{device_group}/{rulebase_key}_{name}"

                if operation == "create":
                    params = {
                        k: v for k, v in rule.items()
                        if k not in ("move", "name") and v is not None
                    }
                    ok = self._upsert_rule({"name": name, **params})
                    results[result_key] = ok
                    if ok and move:
                        pending_moves.append((name, move, result_key))
                elif operation == "delete":
                    results[result_key] = self._delete_rule(name)
                elif operation == "list":
                    results[result_key] = self._list_rule(name)
                elif operation == "move":
                    if not move:
                        log.warning("Rule '%s' has no move parameters", name)
                        results[result_key] = False
                    else:
                        results[result_key] = self._move_rule(name, move)

            # Apply moves after all rules exist/are updated.
            for name, move, result_key in pending_moves:
                if not self._move_rule(name, move):
                    results[result_key] = False
        return True


    def _check_audit(self):
        if not self.audit_comment:
            log.error("Rule creation requires an audit comment")
            return False
        comment = str(self.audit_comment).strip().upper()
        if not AUDIT_RE.fullmatch(comment):
            log.error("Invalid audit comment %r; expected CHG#######, "
                      "RITM#######, or INC########", self.audit_comment)
            return False
        self.audit_comment = comment
        return True

    def _commit(self, results):
        failures = [name for name, ok in results.items() if ok is False]
        if not self.commit_changes:
            log.info("Updated candidate configuration; not committed")
            return
        if failures:
            log.warning("Commit skipped; %d operation(s) failed", len(failures))
            return
        log.info("Committing changes...")
        try:
            result = self.panorama.commit(
                admins=[self.username] if self.username else None, sync=True
            )
        except Exception as exc:
            log.error("Commit failed: %s", exc)
            results["commit"] = False
            return
        if isinstance(result, dict) and result.get("success") is False:
            log.error("Commit failed: %s",
                      result.get("messages") or result.get("result") or "unknown")
            results["commit"] = False
            return
        log.info("Commit completed")

    def run(self, operation, config):
        results = {}
        if config.get("errors"):
            for error in config["errors"]:
                log.error("Configuration error: %s", error)
            results["validation"] = False
            return results

        rules = config.get("rules") or {}
        objects = config.get("objects") or {}
        has_rules = any(r for sections in rules.values() for r in sections.values())
        if operation == "create" and has_rules and not self._check_audit():
            results["validation"] = False
            return results

        try:
            for device_group in sorted(set(objects) | set(rules)):
                if not self._set_scope(device_group):
                    results[f"scope_{device_group}"] = False
                    continue

                object_data = objects.get(device_group)
                rule_data = rules.get(device_group)
                if operation == "delete":
                    stages = [
                        (rule_data, self._rule_ops),
                        (object_data, self._object_ops),
                    ]
                else:
                    stages = [
                        (object_data, self._object_ops),
                        (rule_data, self._rule_ops),
                    ]

                for data, runner in stages:
                    if data and not runner(operation, data, device_group, results):
                        results[f"{device_group}/aborted"] = False
                        return results

            if operation in ("create", "delete", "move") and results:
                self._commit(results)
            return results
        except Exception as exc:
            log.error("Error during %s: %s", operation, exc, exc_info=True)
            results[f"operation_{operation}"] = False
            return results


def _arguments(argv=None):
    class Password(argparse.Action):
        def __call__(self, parser, namespace, values, option_string):
            setattr(namespace, self.dest, values or getpass.getpass())

    parser = argparse.ArgumentParser(
        description="Manage Panorama objects and security rules."
    )
    parser.add_argument("-H", "--hostname", help="Panorama hostname or IP")
    parser.add_argument("-u", "--username", help="Panorama admin username")
    parser.add_argument("-f", "--file", required=True, help="Excel or JSON config")
    parser.add_argument(
        "-o", "--operation", choices=["create", "delete", "move", "list"],
        nargs="?", const="list", default="list", help="Operation (default: list)",
    )
    auth = parser.add_mutually_exclusive_group()
    auth.add_argument("-p", "--password", action=Password, nargs="?",
                      dest="passwd", help="Panorama admin password")
    auth.add_argument("-a", "--apikey", help="Panorama API key")
    parser.add_argument("--audit", help="Rule audit comment")
    parser.add_argument("--commit", action="store_true", help="Commit changes")
    parser.add_argument("--check", action="store_true",
                        help="Validate config offline for the chosen operation")
    args = parser.parse_args(argv)
    if not args.check and not args.hostname:
        parser.error("--hostname is required unless --check is used")
    return args


def _config_path(value):
    path = Path(value).expanduser()
    if path.is_absolute():
        return path if path.is_file() else None
    here = Path(__file__).resolve().parent
    for base in (Path.cwd(), here, here / "config"):
        candidate = base / path
        if candidate.is_file():
            return candidate
    return None


def _vault_secret(key):
    """Read one secret from the optional local encrypted vault."""
    for base in (Path.home() / "python-project" / "modules", Path.cwd(),
                 Path(__file__).resolve().parent):
        if (base / "encryption.py").is_file():
            sys.path.insert(0, str(base))
            break
    from encryption import CredentialManager

    return CredentialManager(
        file_path=Path(os.environ.get(
            "PANOS_VAULT_DIR", Path.home() / "python-project" / "secrets")),
        file_name=os.environ.get("PANOS_VAULT_FILE", "panos_secrets.bin"),
    ).decrypt(os.environ.get("PANOS_VAULT_KEY")).get(key)


def _summary(config):
    objects, rules = config.get("objects") or {}, config.get("rules") or {}
    for device_group in sorted(set(objects) | set(rules)):
        parts = [f"{key}={len(value)}"
                 for section in (objects, rules)
                 for key, value in (section.get(device_group) or {}).items()]
        log.info("%s: %s", device_group, ", ".join(parts))


def main(argv=None):
    args = _arguments(argv)
    path = _config_path(args.file)
    if path is None:
        log.error("Configuration file not found: %s", args.file)
        return 1
    try:
        config = _load(path)
    except Exception as exc:
        log.error("Failed to load '%s': %s", path, exc)
        return 1

    audit = args.audit or config.get("audit_comment")

    if args.check:
        _summary(config)
        errors = list(config.get("errors") or [])
        if args.operation == "create" and any(
            records for sections in (config.get("rules") or {}).values()
            for records in sections.values()
        ):
            if not audit:
                errors.append("rule creation requires an audit comment")
            elif not AUDIT_RE.fullmatch(str(audit).strip().upper()):
                errors.append(f"invalid audit comment {audit!r}")
        for error in errors:
            log.error("Configuration error: %s", error)
        if errors:
            return 1
        log.info("Configuration is valid")
        return 0

    if not config.get("objects") and not config.get("rules"):
        log.info("Nothing to do")
        return 0

    api_key = args.apikey
    username = args.username
    password = args.passwd or os.environ.get("PANOS_PASSWORD")
    if not api_key and not username:
        try:
            api_key = _vault_secret("pano_apikey")
        except Exception as exc:
            log.error("Vault lookup failed: %s", exc)
            return 1
    if username and not password:
        try:
            password = _vault_secret(username)
        except Exception as exc:
            log.error("Vault lookup failed: %s", exc)
            return 1
    if not api_key and not (username and password):
        log.error("No credentials supplied")
        return 1

    try:
        manager = PanoramaManager(
            hostname=args.hostname,
            username=username,
            password=password,
            api_key=api_key,
            audit_comment=audit,
            commit_changes=args.commit,
        )
    except Exception as exc:
        log.error("Could not initialise: %s", exc)
        return 1

    results = manager.run(args.operation, config)
    log.info("Operation results:")
    for name, ok in results.items():
        log.info("  %s %s", "OK" if ok else "FAILED", name)
    failures = [name for name, ok in results.items() if ok is False]
    if failures:
        log.error("%d operation(s) failed out of %d", len(failures), len(results))
        return 1
    log.info("All operations completed successfully")
    return 0


if __name__ == "__main__":
    sys.exit(main())
