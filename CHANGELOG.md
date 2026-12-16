# Changelog

## [0.1.0] - 2026-12-16

### Added
- `gpo-audit` command for exported Group Policy settings in JSON and CSV.
- JSON input as one GPO object, a list of GPO objects or `{ "gpos": [...] }`.
- CSV input with `name` and `value` columns and optional `gpo` and `path`.
- Rule table for 15 risky settings: AlwaysInstallElevated, EnableLUA,
  DefaultPassword, UseLogonCredential, NoLMHash, LmCompatibilityLevel,
  SMB signing, firewall, Guest account, anonymous enumeration, autorun,
  password length, insecure guest auth and RDP encryption.
- Text and JSON output with `schema_version` 1.
