# gpo-audit

Audit exported Group Policy settings offline. Read JSON or CSV exports and
report risky settings such as AlwaysInstallElevated, disabled UAC, stored
passwords, WDigest plaintext credentials, disabled SMB signing, a disabled
firewall, an active Guest account, weak password length and weak RDP
encryption.

## Install

```console
$ python -m pip install -e .
$ gpo-audit --version
gpo-audit 0.1.0
```

Python 3.10 or newer. Uses only the standard library.

## Usage

```console
$ gpo-audit [--input auto|json|csv] [--format text|json] FILE ...
```

Example with the included JSON and CSV files:

```console
$ gpo-audit examples/corp-policy.json examples/domain-policy.csv
Findings:
  [critical] uac_disabled Corp Baseline: Computer Configuration\Security Options (setting EnableLUA='false'): EnableLUA is disabled; User Account Control is off
  [critical] default_password Domain Workstations: Computer\Security Options (setting DefaultPassword='Winter2026!'): DefaultPassword is set; the account password is stored in policy
  [critical] always_install_elevated Domain Workstations: Computer\Windows Installer (setting AlwaysInstallElevated='1'): AlwaysInstallElevated is enabled; any user can install MSI packages with SYSTEM privileges
  [high] wdigest_enabled Corp Baseline (setting UseLogonCredential='1'): UseLogonCredential is enabled; WDigest may keep plaintext credentials in memory
  [high] smb_signing_disabled Domain Workstations (setting RequireSecuritySignature='0'): RequireSecuritySignature is disabled; SMB signing is not required
  [medium] weak_password_length Corp Baseline (setting MinimumPasswordLength='8'): MinimumPasswordLength is below 12
  [medium] autorun_enabled Domain Workstations (setting NoDriveTypeAutoRun='0'): NoDriveTypeAutoRun is 0; autorun is enabled for all drive types

Summary: 3 critical, 2 high, 2 medium, 0 low - 7 finding(s)
```

The command exits with 1 because it found critical or high findings. A file
with no findings prints `No findings.` and exits 0.

`--format json` prints:

```json
{
  "schema_version": 1,
  "findings": [
    {
      "code": "uac_disabled",
      "severity": "critical",
      "gpo": "Corp Baseline",
      "path": "Computer Configuration\\Security Options",
      "setting": "EnableLUA",
      "value": "false",
      "message": "EnableLUA is disabled; User Account Control is off"
    }
  ],
  "summary": {"critical": 3, "high": 2, "medium": 2, "low": 0, "total": 7}
}
```

Findings are sorted by severity, GPO name, path, setting name and code.

## Input formats

### JSON

One of these shapes:

- One GPO object: `{"name": "Corp", "settings": [{"name": "...", "value": "...", "path": "..."}]}`.
  `name` defaults to the file stem and `path` is optional.
- A list of GPO objects `[{"name": "...", "settings": [...]}, ...]`.
- An object with a `gpos` list: `{"gpos": [{"name": "...", "settings": [...]}]}`.

Setting values can be strings, numbers or booleans. Booleans become `true` or
`false`. A null value becomes an empty string.

### CSV

The header must contain `name` and `value` columns (case-insensitive). Optional
`gpo` and `path` columns are recognized. A blank `gpo` uses the file stem.

```csv
gpo,name,value,path
Domain Workstations,AlwaysInstallElevated,1,Computer\Windows Installer
```

File format detection uses the `.json`/`.csv` extension and then the content.
Use `--input` for other names.

## Checks

Setting names are matched after lowercasing and removing spaces, underscores
and dashes, so `Minimum Password Length` matches `minimumpasswordlength`.

| Code | Severity | Setting | Condition |
| --- | --- | --- | --- |
| `uac_disabled` | critical | `EnableLUA` | false |
| `always_install_elevated` | critical | `AlwaysInstallElevated` | true |
| `default_password` | critical | `DefaultPassword` | not empty |
| `wdigest_enabled` | high | `UseLogonCredential` | true |
| `lm_hash_stored` | high | `NoLMHash` | false |
| `weak_lm_compatibility` | high | `LmCompatibilityLevel` | below 3 |
| `smb_signing_disabled` | high | `RequireSecuritySignature` | false |
| `firewall_disabled` | high | `EnableFirewall` | false |
| `guest_account_enabled` | high | `EnableGuestAccount` | true |
| `anonymous_enumeration` | medium | `RestrictAnonymous` | 0 |
| `anonymous_sam_enumeration` | medium | `RestrictAnonymousSAM` | false |
| `autorun_enabled` | medium | `NoDriveTypeAutoRun` | 0 |
| `weak_password_length` | medium | `MinimumPasswordLength` | below 12 |
| `insecure_guest_auth` | medium | `AllowInsecureGuestAuth` | true |
| `weak_rdp_encryption` | medium | `MinEncryptionLevel` | below 2 |

Boolean words: true is `1`, `true`, `yes`, `enabled`, `on`; false is `0`,
`false`, `no`, `disabled`, `off` (case-insensitive). Other values and
non-numeric values for integer settings are ignored. `DefaultPassword` values
of `None`, `Not set`, `<not set>` or empty are treated as unset.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | All files were read and have no critical or high findings. |
| `1` | At least one critical or high finding. |
| `2` | Unreadable file, invalid JSON, invalid CSV, unknown format or bad arguments. |

## Limits

- The tool reads plain JSON and CSV exports only. It does not parse Group
  Policy folders from SYSVOL, `Registry.pol`, XML policy reports or the
  `Get-GPOReport` XML format, and it does not query Active Directory, LDAP or
  WMI.
- Only the 15 settings in the table are checked. Other settings are ignored.
- The rule table is static and heuristic. It has no knowledge of OS versions
  or of local override settings, so a reported value can differ from the
  effective policy on a host.
- Domain context is not evaluated: links, inheritance, security filtering,
  WMI filters, blocked inheritance and loopback processing are out of scope.
- Values are compared as text; numeric settings use base-10 integers only.
  Registry numeric forms such as `0x00000001` are not converted.
- Setting names are matched on a normalized name, not on a registry path.
  Two settings with the same normalized name are evaluated separately.
- CSV rows with missing `name` values are errors; extra columns are ignored.
  JSON entry values that are lists or objects are errors.
- JSON output uses `schema_version` 1; new keys may be added without removing
  or renaming existing keys.

## Development

```console
$ python -m pip install -e ".[dev]"
$ ruff check .
$ ruff format --check .
$ mypy src
$ pytest --cov=gpo_audit --cov-fail-under=85
```

CI runs these checks with Python 3.10, 3.11 and 3.12. The `Release` workflow
checks the tag against `pyproject.toml`, builds the wheel and sdist, and
creates the GitHub release.

## License

MIT. See [LICENSE](LICENSE).
