# KING VPN — Xray Config Forgery / Diagnostic Privacy Session 057

Date: 2026-12-15
Repository: `cafeeteriaa/King-vpn`
Branch: `work/traffic-forgery-session020`
Parent: `5bd289df3f16f1ac5ff2c7037a78f3353821ef11`
Commit: `00ff2a4be41b7be0e00d14d94c7665cf360b20da`
Scope: Xray config-forgery diagnostic privacy; additive redaction hardening only.

## OODA / RCA

Inspection of the live branch found that `redactSensitiveDiagnostic` covered URI credentials, Bearer tokens and common key/value secrets, but HTTP `Basic` and multi-field `Digest` authorization headers were not fully consumed. `Proxy-Authorization` was not explicitly included in the structured secret-key matcher. A Basic/Digest header could therefore leave credential material in runtime diagnostics.

## Implementation

- Added complete-line redaction for `Authorization` and `Proxy-Authorization` headers using Bearer, Basic and Digest schemes. Digest's multi-parameter value is removed as one unit.
- Added `proxy-authorization` / `proxy_authorization` to structured key-value redaction and expanded supported auth-scheme value matching.
- Preserved existing URI, API-key, password, UUID, GitHub-token, query-token and Bearer redaction behavior.
- Added four focused regression tests: Basic header with multiline context preservation; complete multi-field Digest redaction; proxy Bearer header plus structured proxy authorization; and benign-text / existing-key redaction.
- No VPN feature, profile field, transport, core, runtime callback, or connection behavior was removed, disabled, restricted or weakened.

## Three reviews

1. Technical: header-specific matching executes before generic key/value sanitization; Digest's comma-separated fields are consumed through the line ending.
2. Security: sensitive header values are replaced while header labels and surrounding diagnostic context remain available. No credential is intentionally retained in the test outputs.
3. Regression: existing redaction stages remain in place; new tests assert both secret absence and preservation of non-sensitive context.

## Verification

- Commit is present on the development branch; PR #150 remains draft and unmerged.
- Exact-head GitHub Actions run #9820 (run ID `49592245672`) and push run #9819 (run ID `49592225925`) were observed pending at handover. No Dart test or analyzer pass is claimed yet.
- Prior run #9818 belongs to parent commit `5bd289d...`, not this change; its source-guard step passed and its Android native build was still progressing. It cannot verify Session 057.
- Local Dart/Flutter execution is unavailable in this environment.
- Device/TUN, native Xray parse, live DNS/IP-leak, real traffic and resource measurements remain UNVERIFIED.

## Delivery hashes (SHA-256)

- `lib/self_repair_policy.dart`: `d956431e33393d2c41ca6a369746e0b7f3064ab3d913dee6d7654fcc4a744ce3`
- `test/self_repair_policy_test.dart`: `3ffa54da36c40d877788d7328bf3f837235b29845eebf6220af91b6ac2fb9ac0`
- `KING_VPN_SESSION057.patch`: `89da70d29a157314fe052364b4b3b8308ceb61e937797ebb0b8c00617f2084e9`

## Status

`SOURCE_COMMITTED / CI_PENDING / DEVICE_AND_LIVE_NETWORK_UNVERIFIED / XRAY_IN_PROGRESS / NO_LATER_CORE_STARTED / MAIN_UNTOUCHED`
