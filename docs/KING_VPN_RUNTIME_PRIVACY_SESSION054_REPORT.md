# KING VPN — Xray Runtime Recovery & Privacy Session 054

Date: 2026-12-15
Repository: `cafeeteriaa/King-vpn`
Branch: `work/traffic-forgery-session020`
Base HEAD: `af689c74a60ca15e08b85b5a35e17ee48edb7bc5`

## Scope
Xray Config Forgery runtime transaction recovery and diagnostic privacy.

## Findings
The runtime transaction correctly serializes apply/rollback operations and restores the previous config after a failed candidate. However, callback exception strings were returned raw in `applyError`, `rollbackError` and explicit rollback's `error` field. Native/runtime exceptions can include protocol URIs, UUIDs, tokens, passwords or API keys. The project already has a shared `redactSensitiveDiagnostic` sanitizer used by the error journal.

## Implementation
- Reuse the existing shared sanitizer from `self_repair_policy.dart`; no duplicate redaction implementation.
- Sanitize candidate-apply errors, automatic-rollback errors and explicit rollback callback errors before returning transaction results.
- Preserve non-sensitive diagnostic context such as exception type and the leading failure message.
- Runtime state transitions and rollback decisions are unchanged.

## Tests added/updated
- Candidate callback error includes a VLESS URI and token; the returned diagnostic must retain the failure context while redacting the URI/token.
- Automatic rollback callback error includes a password; returned diagnostic must redact it.
- Explicit rollback callback error includes an API key; returned diagnostic must redact it.
- Existing rollback success/failure, stale-source, invalid-snapshot and serialized-concurrency tests remain unchanged.

## Review
1. Technical: one shared redaction policy now protects all three runtime transaction error-return paths.
2. Security/privacy: credential-bearing URIs, password and API-key values are removed before error data leaves the transaction.
3. Regression: only error payload strings are sanitized; transaction statuses, fingerprints, rollback snapshots and callback ordering are unchanged.

## Verification / blockers
- Source/test commit: `6ee9778d25478a4d7d8e0e71165a3831b6cb76f6`; matching CI is pending.
- No local Dart/Flutter SDK execution in this environment.
- Android runtime, native Xray acceptance, device/TUN, live DNS/IP-leak and real-network behavior remain UNVERIFIED.
- Xray remains IN PROGRESS; no later core started; main untouched.
