"""Tests for gpo-audit rule table, JSON/CSV parsers and CLI."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from gpo_audit import __version__
from gpo_audit.cli import main
from gpo_audit.core import (
    RULES,
    AuditError,
    Setting,
    audit_file,
    audit_settings,
    audit_text,
    detect_format,
    normalize_name,
    parse_gpo_csv,
    parse_gpo_json,
)


def codes(findings: list) -> list[str]:
    return [finding.code for finding in findings]


def risky_settings() -> list[Setting]:
    return [
        Setting("Corp", "AlwaysInstallElevated", "1", "Windows\\Installer"),
        Setting("Corp", "EnableLUA", "false", None),
        Setting("Corp", "DefaultPassword", "Winter2026!", None),
        Setting("Corp", "UseLogonCredential", "true", None),
        Setting("Corp", "NoLMHash", "0", None),
        Setting("Corp", "LmCompatibilityLevel", "2", None),
        Setting("Corp", "RequireSecuritySignature", "false", None),
        Setting("Corp", "EnableFirewall", "0", None),
        Setting("Corp", "EnableGuestAccount", "1", None),
        Setting("Corp", "RestrictAnonymous", "0", None),
        Setting("Corp", "RestrictAnonymousSAM", "false", None),
        Setting("Corp", "NoDriveTypeAutoRun", "0", None),
        Setting("Corp", "MinimumPasswordLength", "8", None),
        Setting("Corp", "AllowInsecureGuestAuth", "1", None),
        Setting("Corp", "MinEncryptionLevel", "1", None),
    ]


def test_rule_table_reports_every_risky_setting() -> None:
    findings = audit_settings(risky_settings())
    assert codes(findings) == [
        "always_install_elevated",
        "uac_disabled",
        "default_password",
        "wdigest_enabled",
        "lm_hash_stored",
        "weak_lm_compatibility",
        "smb_signing_disabled",
        "firewall_disabled",
        "guest_account_enabled",
        "anonymous_enumeration",
        "anonymous_sam_enumeration",
        "autorun_enabled",
        "weak_password_length",
        "insecure_guest_auth",
        "weak_rdp_encryption",
    ]
    assert [finding.severity for finding in findings] == [
        "critical",
        "critical",
        "critical",
        "high",
        "high",
        "high",
        "high",
        "high",
        "high",
        "medium",
        "medium",
        "medium",
        "medium",
        "medium",
        "medium",
    ]
    assert len(RULES) == 15
    first = findings[0]
    assert first.gpo == "Corp"
    assert first.path == "Windows\\Installer"
    assert first.setting == "AlwaysInstallElevated"
    assert first.value == "1"
    assert first.location() == "Corp: Windows\\Installer"
    assert "any user can install MSI packages" in first.message
    assert findings[1].location() == "Corp"
    assert findings[1].message == "EnableLUA is disabled; User Account Control is off"
    assert findings[2].message == "DefaultPassword is set; the account password is stored in policy"


def test_name_normalization_matches_rule_names() -> None:
    assert normalize_name(" Always_Install-Elevated ") == "alwaysinstallelevated"
    assert normalize_name("Minimum Password Length") == "minimumpasswordlength"
    settings = [
        Setting("G", " minimum password length ", "6", None),
        Setting("G", "ENABLE_LUA", "0", None),
        Setting("G", "UnknownSetting", "1", None),
    ]
    assert codes(audit_settings(settings)) == ["weak_password_length", "uac_disabled"]


def test_safe_or_boundary_values_are_clean() -> None:
    settings = [
        Setting("G", "AlwaysInstallElevated", "false", None),
        Setting("G", "EnableLUA", "1", None),
        Setting("G", "DefaultPassword", "", None),
        Setting("G", "DefaultPassword", "<not set>", None),
        Setting("G", "DefaultPassword", "None", None),
        Setting("G", "UseLogonCredential", "0", None),
        Setting("G", "NoLMHash", "1", None),
        Setting("G", "LmCompatibilityLevel", "3", None),
        Setting("G", "RequireSecuritySignature", "true", None),
        Setting("G", "EnableFirewall", "1", None),
        Setting("G", "EnableGuestAccount", "false", None),
        Setting("G", "RestrictAnonymous", "1", None),
        Setting("G", "RestrictAnonymousSAM", "true", None),
        Setting("G", "NoDriveTypeAutoRun", "1", None),
        Setting("G", "MinimumPasswordLength", "12", None),
        Setting("G", "AllowInsecureGuestAuth", "false", None),
        Setting("G", "MinEncryptionLevel", "2", None),
    ]
    assert audit_settings(settings) == []


def test_invalid_numbers_and_bool_words_are_ignored() -> None:
    settings = [
        Setting("G", "LmCompatibilityLevel", "abc", None),
        Setting("G", "MinimumPasswordLength", "", None),
        Setting("G", "MinEncryptionLevel", "high", None),
        Setting("G", "EnableGuestAccount", "maybe", None),
        Setting("G", "RestrictAnonymous", "", None),
        Setting("G", "NoDriveTypeAutoRun", "two", None),
    ]
    assert audit_settings(settings) == []


@pytest.mark.parametrize("value", ["1", "true", "TRUE", "yes", "enabled", "on"])
def test_truthy_words_enable_boolean_check(value: str) -> None:
    findings = audit_settings([Setting("G", "EnableGuestAccount", value, None)])
    assert codes(findings) == ["guest_account_enabled"]


@pytest.mark.parametrize("value", ["0", "false", "FALSE", "no", "disabled", "off"])
def test_falsy_words_trigger_disabled_boolean_check(value: str) -> None:
    findings = audit_settings([Setting("G", "EnableLUA", value, None)])
    assert codes(findings) == ["uac_disabled"]


def test_parse_gpo_json_single_object() -> None:
    text = json.dumps(
        {
            "name": "Corp Baseline",
            "settings": [
                {"name": "EnableLUA", "value": False, "path": "Computer\\Windows"},
                {"name": "MinimumPasswordLength", "value": 8},
                {"name": "Note", "value": "text"},
                {"name": "EnableGuestAccount", "value": "true"},
                {"name": "NoLMHash", "value": 1},
            ],
        }
    )
    settings = parse_gpo_json(text)
    assert [(s.gpo, s.name, s.value, s.path) for s in settings] == [
        ("Corp Baseline", "EnableLUA", "false", "Computer\\Windows"),
        ("Corp Baseline", "MinimumPasswordLength", "8", None),
        ("Corp Baseline", "Note", "text", None),
        ("Corp Baseline", "EnableGuestAccount", "true", None),
        ("Corp Baseline", "NoLMHash", "1", None),
    ]
    findings = audit_settings(settings)
    assert codes(findings) == ["uac_disabled", "weak_password_length", "guest_account_enabled"]
    assert findings[0].path == "Computer\\Windows"
    assert findings[0].value == "false"


def test_parse_gpo_json_list_and_gpos_and_defaults() -> None:
    as_list = json.dumps(
        [
            {"name": "G1", "settings": [{"name": "EnableFirewall", "value": 0}]},
            {"settings": [{"name": "EnableGuestAccount", "value": True}]},
        ]
    )
    findings = audit_settings(parse_gpo_json(as_list, "domain.json"))
    assert [(f.gpo, f.code) for f in findings] == [
        ("G1", "firewall_disabled"),
        ("domain", "guest_account_enabled"),
    ]
    wrapped = json.dumps(
        {
            "gpos": [
                {"name": "G2", "settings": [{"name": "RestrictAnonymous", "value": 0}]},
                {"settings": []},
            ]
        }
    )
    findings = audit_settings(parse_gpo_json(wrapped))
    assert [(f.gpo, f.code) for f in findings] == [("G2", "anonymous_enumeration")]
    assert parse_gpo_json('{"name": "Empty", "settings": []}') == []
    assert parse_gpo_json('{"gpos": []}') == []


@pytest.mark.parametrize(
    ("text", "match"),
    [
        ("{not json", "invalid JSON"),
        ('"text"', "cannot find GPO settings"),
        ("42", "cannot find GPO settings"),
        ('{"name": "NoSettings"}', "cannot find GPO settings"),
        ('{"settings": {}}', "cannot find GPO settings"),
        ('{"name": "", "settings": []}', "GPO name must be"),
        ('{"settings": ["bad"]}', "not an object"),
        ('{"settings": [{}]}', "without a name"),
        ('{"settings": [{"name": "A", "value": ["x"]}]}', "invalid value"),
        ('{"settings": [{"name": "A", "path": 5}]}', "invalid path"),
        ('{"gpos": ["bad"]}', "is not an object"),
        ('{"gpos": [{"name": "X"}]}', "no settings list"),
        ('{"gpos": [{"name": 5, "settings": []}]}', "invalid name"),
        ('[{"settings": ["x"]}]', "not an object"),
        ('[{"name": "", "settings": []}]', "invalid name"),
        ('[{"name": "X"}]', "no settings list"),
    ],
)
def test_parse_gpo_json_errors(text: str, match: str) -> None:
    with pytest.raises(AuditError, match=match):
        parse_gpo_json(text)


def test_parse_gpo_csv() -> None:
    text = (
        "Name,Value,GPO,Path\n"
        "EnableLUA,0,Corp,Computer\\Windows\n"
        "MinimumPasswordLength, 7 ,,\n"
        '"AllowInsecureGuestAuth","true",Branch,\n'
        'Note,"hello, world",Corp,\n'
    )
    settings = parse_gpo_csv(text, "export.csv")
    assert [(s.gpo, s.name, s.value, s.path) for s in settings] == [
        ("Corp", "EnableLUA", "0", "Computer\\Windows"),
        ("export", "MinimumPasswordLength", "7", None),
        ("Branch", "AllowInsecureGuestAuth", "true", None),
        ("Corp", "Note", "hello, world", None),
    ]
    findings = audit_settings(settings)
    assert [(f.code, f.gpo) for f in findings] == [
        ("uac_disabled", "Corp"),
        ("weak_password_length", "export"),
        ("insecure_guest_auth", "Branch"),
    ]


def test_parse_gpo_csv_errors() -> None:
    with pytest.raises(AuditError, match="empty CSV"):
        parse_gpo_csv("")
    with pytest.raises(AuditError, match="needs 'name' and 'value' columns"):
        parse_gpo_csv("setting,val\nEnableLUA,0\n")
    with pytest.raises(AuditError, match="needs 'name' and 'value' columns"):
        parse_gpo_csv("name\nEnableLUA\n")
    with pytest.raises(AuditError, match="CSV row 2 has no setting name"):
        parse_gpo_csv("name,value\n,0\n")
    with pytest.raises(AuditError, match="CSV row 3 has no setting name"):
        parse_gpo_csv("name,value\nEnableLUA,0\n , \n")
    assert parse_gpo_csv("name,value\n\n") == []


def test_detect_format() -> None:
    assert detect_format("policy.json", "") == "json"
    assert detect_format("policy.csv", "") == "csv"
    assert detect_format("export.txt", '  {"name": "G", "settings": []}') == "json"
    assert detect_format("export.txt", "[") == "json"
    assert detect_format("export.txt", "name,value\nEnableLUA,0\n") == "csv"
    with pytest.raises(AuditError, match="cannot detect format"):
        detect_format("export.txt", "")
    with pytest.raises(AuditError, match="cannot detect format"):
        detect_format("export.txt", "   \n")


def test_audit_text_and_file_overrides_errors(tmp_path: Path) -> None:
    text = '{"name": "G", "settings": [{"name": "EnableFirewall", "value": 0}]}'
    assert codes(audit_text(text, "json", "x.json")) == ["firewall_disabled"]
    with pytest.raises(AuditError, match="unknown input format"):
        audit_text(text, "xml", "x.xml")
    dummy = tmp_path / "dummy.json"
    dummy.write_text(text, encoding="utf-8")
    with pytest.raises(AuditError, match="unknown input format"):
        audit_file(str(dummy), "xml")
    path = tmp_path / "notes.txt"
    path.write_text(text, encoding="utf-8")
    assert codes(audit_file(str(path))) == ["firewall_disabled"]
    assert codes(audit_file(str(path), "json")) == ["firewall_disabled"]
    with pytest.raises(AuditError, match="cannot read"):
        audit_file(str(tmp_path / "missing.json"))
    binary = tmp_path / "binary.json"
    binary.write_bytes(b"\xff\xfe")
    with pytest.raises(AuditError, match="cannot read"):
        audit_file(str(binary))


def test_audit_text_sorts_severity_then_gpo(tmp_path: Path) -> None:
    text = json.dumps(
        [
            {"name": "Beta", "settings": [{"name": "EnableGuestAccount", "value": 1}]},
            {"name": "Alpha", "settings": [{"name": "EnableFirewall", "value": 0}]},
            {"name": "Alpha", "settings": [{"name": "AlwaysInstallElevated", "value": 1}]},
        ]
    )
    findings = audit_text(text, "json", "x.json")
    assert [(f.severity, f.gpo, f.code) for f in findings] == [
        ("critical", "Alpha", "always_install_elevated"),
        ("high", "Alpha", "firewall_disabled"),
        ("high", "Beta", "guest_account_enabled"),
    ]


def test_cli_text_and_json_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    policy = tmp_path / "corp.json"
    policy.write_text(
        json.dumps(
            {
                "name": "Corp Baseline",
                "settings": [
                    {"name": "EnableLUA", "value": False, "path": "Computer\\Windows"},
                    {"name": "MinimumPasswordLength", "value": 8},
                ],
            }
        ),
        encoding="utf-8",
    )
    table = tmp_path / "domain.csv"
    table.write_text(
        "gpo,name,value\nDomain,EnableFirewall,0\nDomain,AlwaysInstallElevated,1\n",
        encoding="utf-8",
    )
    assert main([str(policy), str(table)]) == 1
    out = capsys.readouterr().out
    assert "Findings:" in out
    assert (
        "  [critical] always_install_elevated Domain (setting AlwaysInstallElevated='1'): "
        "AlwaysInstallElevated is enabled; any user can install MSI packages with "
        "SYSTEM privileges" in out
    )
    assert (
        "  [critical] uac_disabled Corp Baseline: Computer\\Windows (setting EnableLUA='false'): "
        "EnableLUA is disabled; User Account Control is off" in out
    )
    assert "  [high] firewall_disabled Domain (setting EnableFirewall='0'):" in out
    assert (
        "  [medium] weak_password_length Corp Baseline "
        "(setting MinimumPasswordLength='8'): MinimumPasswordLength is below 12" in out
    )
    assert "Summary: 2 critical, 1 high, 1 medium, 0 low - 4 finding(s)" in out
    assert main([str(policy), "--format", "json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == 1
    assert payload["findings"] == [
        {
            "code": "uac_disabled",
            "severity": "critical",
            "gpo": "Corp Baseline",
            "path": "Computer\\Windows",
            "setting": "EnableLUA",
            "value": "false",
            "message": "EnableLUA is disabled; User Account Control is off",
        },
        {
            "code": "weak_password_length",
            "severity": "medium",
            "gpo": "Corp Baseline",
            "path": None,
            "setting": "MinimumPasswordLength",
            "value": "8",
            "message": "MinimumPasswordLength is below 12",
        },
    ]
    assert payload["summary"] == {"critical": 1, "high": 0, "medium": 1, "low": 0, "total": 2}


def test_cli_clean_and_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    clean = tmp_path / "clean.json"
    clean.write_text(
        json.dumps(
            {
                "name": "Clean",
                "settings": [
                    {"name": "EnableLUA", "value": True},
                    {"name": "EnableFirewall", "value": 1},
                ],
            }
        ),
        encoding="utf-8",
    )
    assert main([str(clean)]) == 0
    assert capsys.readouterr().out.strip() == "No findings."
    bad = tmp_path / "bad.json"
    bad.write_text("{broken", encoding="utf-8")
    assert main([str(bad)]) == 2
    err = capsys.readouterr().err
    assert "gpo-audit: error:" in err
    assert "invalid JSON" in err
    assert main([str(tmp_path / "missing.json")]) == 2
    assert "cannot read" in capsys.readouterr().err


def test_cli_input_override_and_version(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    table = tmp_path / "export.dat"
    table.write_text("name,value\nEnableFirewall,0\n", encoding="utf-8")
    assert main([str(table), "--input", "csv"]) == 1
    assert "firewall_disabled" in capsys.readouterr().out
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ == "0.1.0"
    assert "gpo-audit 0.1.0" in capsys.readouterr().out


def test_module_entry_point() -> None:
    root = Path(__file__).resolve().parent.parent
    env = {**os.environ, "PYTHONPATH": str(root / "src")}
    completed = subprocess.run(
        [sys.executable, "-m", "gpo_audit", "--version"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert completed.returncode == 0
    assert "gpo-audit 0.1.0" in completed.stdout
