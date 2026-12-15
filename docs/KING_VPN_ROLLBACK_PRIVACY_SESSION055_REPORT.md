# KING VPN — Xray Rollback Parse-Error Privacy Session 055

Date: 2026-12-15
Repository: `cafeeteriaa/King-vpn`
Branch: `work/traffic-forgery-session020`
Source/test commit: `c1fc1357421a6a08b127910ad6ad0cd152809737`

## Scope
Follow-up to Session 054: ensure malformed rollback-snapshot diagnostics also use the shared privacy sanitizer.

## Change
- Replaced the remaining raw `error.toString()` return in rollback snapshot parsing/validation with `redactSensitiveDiagnostic`.
- Updated the malformed rollback JSON regression fixture to contain an API-key field and asserted that the returned diagnostic does not disclose its value.
- All runtime transaction error-return paths now sanitize callback and parse/validation exception strings.

## Verification
- Source and test edits are committed and re-fetched from GitHub.
- Matching CI for this exact source commit is pending; no local Dart/Flutter test result is claimed.
- Device/TUN, native Xray runtime, DNS/IP leak and live-network behavior remain UNVERIFIED.

## Review
1. Technical: sanitization is applied consistently before any runtime-transaction error string is returned.
2. Privacy: API-key material in malformed rollback snapshots is not exposed through the error field.
3. Regression: rejected status and no-runtime-callback behavior remain unchanged.

Xray remains IN PROGRESS; no later core started; main untouched.
