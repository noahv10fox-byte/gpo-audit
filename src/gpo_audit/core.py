"""Audit exported Group Policy settings from JSON and CSV files offline."""

from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}
TRUE_VALUES = frozenset({"1", "true", "yes", "enabled", "on"})
FALSE_VALUES = frozenset({"0", "false", "no", "disabled", "off"})


class AuditError(ValueError):
    """The input cannot be read or parsed as a supported file."""


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    gpo: str
    path: str | None
    setting: str
    value: str
    message: str

    def location(self) -> str:
        return f"{self.gpo}: {self.path}" if self.path else self.gpo

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "severity": self.severity,
            "gpo": self.gpo,
            "path": self.path,
            "setting": self.setting,
            "value": self.value,
            "message": self.message,
        }


@dataclass(frozen=True)
class Setting:
    gpo: str
    name: str
    value: str
    path: str | None


def normalize_name(name: str) -> str:
    """Normalize a setting name: lowercase and drop spaces, underscores and dashes."""
    return re.sub(r"[\s_\-]+", "", name).lower()


def _bool_value(value: str) -> bool | None:
    lowered = value.strip().lower()
    if lowered in TRUE_VALUES:
        return True
    if lowered in FALSE_VALUES:
        return False
    return None


def _int_value(value: str) -> int | None:
    try:
        return int(value.strip())
    except ValueError:
        return None


def _bool_check(
    expected: bool,
    code: str,
    severity: str,
    message: str,
) -> Callable[[Setting], Finding | None]:
    def check(setting: Setting) -> Finding | None:
        parsed = _bool_value(setting.value)
        if parsed is None or parsed is not expected:
            return None
        return Finding(
            code, severity, setting.gpo, setting.path, setting.name, setting.value, message
        )

    return check


def _non_empty(code: str, severity: str, message: str) -> Callable[[Setting], Finding | None]:
    def check(setting: Setting) -> Finding | None:
        text = setting.value.strip()
        if not text or text.lower() in ("none", "not set", "<not set>", "null"):
            return None
        return Finding(
            code, severity, setting.gpo, setting.path, setting.name, setting.value, message
        )

    return check


def _int_threshold(
    minimum: int,
    code: str,
    severity: str,
    message: str,
) -> Callable[[Setting], Finding | None]:
    def check(setting: Setting) -> Finding | None:
        parsed = _int_value(setting.value)
        if parsed is None or parsed >= minimum:
            return None
        return Finding(
            code, severity, setting.gpo, setting.path, setting.name, setting.value, message
        )

    return check


def _int_zero(code: str, severity: str, message: str) -> Callable[[Setting], Finding | None]:
    def check(setting: Setting) -> Finding | None:
        parsed = _int_value(setting.value)
        if parsed != 0:
            return None
        return Finding(
            code, severity, setting.gpo, setting.path, setting.name, setting.value, message
        )

    return check


RULES: dict[str, Callable[[Setting], Finding | None]] = {
    "alwaysinstallelevated": _bool_check(
        True,
        "always_install_elevated",
        "critical",
        "AlwaysInstallElevated is enabled; any user can install MSI packages with "
        "SYSTEM privileges",
    ),
    "enablelua": _bool_check(
        False,
        "uac_disabled",
        "critical",
        "EnableLUA is disabled; User Account Control is off",
    ),
    "defaultpassword": _non_empty(
        "default_password",
        "critical",
        "DefaultPassword is set; the account password is stored in policy",
    ),
    "uselogoncredential": _bool_check(
        True,
        "wdigest_enabled",
        "high",
        "UseLogonCredential is enabled; WDigest may keep plaintext credentials in memory",
    ),
    "nolmhash": _bool_check(
        False,
        "lm_hash_stored",
        "high",
        "NoLMHash is disabled; LM password hashes may be stored",
    ),
    "lmcompatibilitylevel": _int_threshold(
        3,
        "weak_lm_compatibility",
        "high",
        "LmCompatibilityLevel is below 3; weaker NTLM/LM responses are allowed",
    ),
    "requiresecuritysignature": _bool_check(
        False,
        "smb_signing_disabled",
        "high",
        "RequireSecuritySignature is disabled; SMB signing is not required",
    ),
    "enablefirewall": _bool_check(
        False,
        "firewall_disabled",
        "high",
        "EnableFirewall is disabled; the Windows firewall is off",
    ),
    "enableguestaccount": _bool_check(
        True,
        "guest_account_enabled",
        "high",
        "EnableGuestAccount is enabled; the Guest account is active",
    ),
    "restrictanonymous": _int_zero(
        "anonymous_enumeration",
        "medium",
        "RestrictAnonymous is 0; anonymous enumeration is allowed",
    ),
    "restrictanonymoussam": _bool_check(
        False,
        "anonymous_sam_enumeration",
        "medium",
        "RestrictAnonymousSAM is disabled; anonymous SAM enumeration is allowed",
    ),
    "nodrivetypeautorun": _int_zero(
        "autorun_enabled",
        "medium",
        "NoDriveTypeAutoRun is 0; autorun is enabled for all drive types",
    ),
    "minimumpasswordlength": _int_threshold(
        12,
        "weak_password_length",
        "medium",
        "MinimumPasswordLength is below 12",
    ),
    "allowinsecureguestauth": _bool_check(
        True,
        "insecure_guest_auth",
        "medium",
        "AllowInsecureGuestAuth is enabled; unauthenticated SMB guest access is allowed",
    ),
    "minencryptionlevel": _int_threshold(
        2,
        "weak_rdp_encryption",
        "medium",
        "MinEncryptionLevel is below 2; weak RDP encryption may be negotiated",
    ),
}


def audit_settings(settings: list[Setting]) -> list[Finding]:
    """Run the rule table over a list of settings."""
    findings: list[Finding] = []
    for setting in settings:
        rule = RULES.get(normalize_name(setting.name))
        if rule is None:
            continue
        finding = rule(setting)
        if finding is not None:
            findings.append(finding)
    return findings


def _make_gpo(name: str, settings: list[object], path: str | None) -> list[Setting]:
    result: list[Setting] = []
    for entry in settings:
        if not isinstance(entry, dict):
            raise AuditError(f"GPO {name!r} has a setting that is not an object")
        raw_name = entry.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise AuditError(f"GPO {name!r} has a setting without a name")
        raw_value = entry.get("value")
        if raw_value is None:
            value = ""
        elif isinstance(raw_value, bool):
            value = "true" if raw_value else "false"
        elif isinstance(raw_value, (str, int, float)):
            value = str(raw_value)
        else:
            raise AuditError(f"GPO {name!r} setting {raw_name!r} has an invalid value")
        raw_path = entry.get("path")
        if raw_path is not None and not isinstance(raw_path, str):
            raise AuditError(f"GPO {name!r} setting {raw_name!r} has an invalid path")
        result.append(Setting(gpo=name, name=raw_name, value=value, path=raw_path))
    return result


def parse_gpo_json(text: str, filename: str = "policy.json") -> list[Setting]:
    """Parse one GPO object, a list of GPOs, or an object with a gpos list."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AuditError(f"invalid JSON in {filename}: {exc}") from exc
    fallback_name = Path(filename).stem
    settings: list[Setting] = []
    if isinstance(data, dict) and isinstance(data.get("settings"), list):
        name = data.get("name", fallback_name)
        if not isinstance(name, str) or not name.strip():
            raise AuditError("GPO name must be a non-empty string")
        settings.extend(_make_gpo(name, data["settings"], None))
    elif isinstance(data, dict) and isinstance(data.get("gpos"), list):
        for index, gpo in enumerate(data["gpos"]):
            if not isinstance(gpo, dict):
                raise AuditError(f"GPO entry {index} is not an object")
            name = gpo.get("name", f"gpo-{index + 1}")
            if not isinstance(name, str) or not name.strip():
                raise AuditError(f"GPO entry {index} has an invalid name")
            entries = gpo.get("settings")
            if not isinstance(entries, list):
                raise AuditError(f"GPO {name!r} has no settings list")
            settings.extend(_make_gpo(name, entries, None))
    elif isinstance(data, list):
        for index, gpo in enumerate(data):
            if not isinstance(gpo, dict):
                raise AuditError(f"GPO entry {index} is not an object")
            name = gpo.get("name", fallback_name)
            if not isinstance(name, str) or not name.strip():
                raise AuditError(f"GPO entry {index} has an invalid name")
            entries = gpo.get("settings")
            if not isinstance(entries, list):
                raise AuditError(f"GPO {name!r} has no settings list")
            settings.extend(_make_gpo(name, entries, None))
    else:
        raise AuditError(
            f"cannot find GPO settings in {filename}; expected an object with 'settings', "
            "an object with 'gpos', or a list of GPO objects"
        )
    return settings


def parse_gpo_csv(text: str, filename: str = "policy.csv") -> list[Setting]:
    """Parse CSV rows with name and value columns and optional gpo and path columns."""
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None:
        raise AuditError(f"empty CSV file: {filename}")
    field_map = {field.strip().lower(): field for field in reader.fieldnames if field}
    if "name" not in field_map or "value" not in field_map:
        raise AuditError("CSV needs 'name' and 'value' columns")
    default_gpo = Path(filename).stem
    settings: list[Setting] = []
    for row_number, row in enumerate(reader, 2):
        raw_name = (row.get(field_map["name"]) or "").strip()
        if not raw_name:
            raise AuditError(f"CSV row {row_number} has no setting name")
        raw_value = row.get(field_map["value"])
        value = "" if raw_value is None else raw_value.strip()
        raw_gpo = (row.get(field_map["gpo"]) or "").strip() if "gpo" in field_map else ""
        raw_path = (row.get(field_map["path"]) or "").strip() if "path" in field_map else ""
        settings.append(
            Setting(
                gpo=raw_gpo or default_gpo,
                name=raw_name,
                value=value,
                path=raw_path or None,
            )
        )
    return settings


def detect_format(path: str, text: str) -> str:
    """Guess whether a file is JSON or CSV."""
    name = Path(path).name.lower()
    stripped = text.lstrip()
    if name.endswith(".json"):
        return "json"
    if name.endswith(".csv"):
        return "csv"
    if stripped.startswith("{") or stripped.startswith("["):
        return "json"
    if stripped:
        return "csv"
    raise AuditError(f"cannot detect format of {path}; use --input")


def audit_text(text: str, fmt: str, filename: str) -> list[Finding]:
    """Parse text in an explicit format and sort the findings."""
    if fmt == "json":
        settings = parse_gpo_json(text, filename)
    elif fmt == "csv":
        settings = parse_gpo_csv(text, filename)
    else:
        raise AuditError(f"unknown input format: {fmt}")
    findings = audit_settings(settings)
    findings.sort(
        key=lambda finding: (
            SEVERITY_RANK[finding.severity],
            finding.gpo,
            finding.path or "",
            finding.setting,
            finding.code,
        )
    )
    return findings


def audit_file(path: str, fmt: str = "auto") -> list[Finding]:
    """Read a file, detect its format when needed and audit it."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AuditError(f"cannot read {path}: {exc}") from exc
    chosen = detect_format(path, text) if fmt == "auto" else fmt
    if chosen not in ("json", "csv"):
        raise AuditError(f"unknown input format: {chosen}")
    return audit_text(text, chosen, path)
