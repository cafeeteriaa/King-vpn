# KING VPN Config Forgery — Session 050
Date: 2026-12-15
Scope: Xray Config Forgery / strict endpoint-port validation.
Branch: `work/traffic-forgery-session020`.
Starting source baseline: `003c8098464662c5901f044962e15617e0582f60`.
Final source commit: `8a634e20f04a9e34092ba1fd3f191fce0ae70ce8`.
Test commit: `4b7db7cc93badb87e337c8befc43e1ae42cc8108`.

## Changes
- Tightened the shared Xray endpoint port validator.
- Integer port values remain accepted only within 1–65535.
- String port values must consist exclusively of ASCII decimal digits before parsing; signs, embedded/leading/trailing whitespace and fractional notation are rejected.
- Hardened profile deserialization as well: endpoint and CDN port strings are converted to integers only after the same decimal-only lexical check. Malformed strings, including `+443` and `-443`, remain in the raw fields and are reported INVALID instead of being normalized by `int.tryParse`.
- Added regression coverage for `+443`, `-443`, leading/trailing whitespace, and `443.0`, across both endpoint and CDN serialized port fields.
- Existing numeric and valid decimal-string port support is retained; no feature was removed.

## Review
- Technical: parsing and validation now apply the same lexical contract at deserialization and transformation boundaries.
- Security: rejects non-decimal port representations that may be interpreted inconsistently by parsers or downstream adapters.
- Regression: focused cases verify raw invalid values are preserved and both endpoint and CDN report states remain INVALID.
- No change was made to HTTP Host authority handling from Session 042.

## Verification
- Source and test edits are committed and re-fetched from the development branch. Source size and line counts were checked after each edit.
- The focused Flutter/Dart test has NOT been executed in this session because a local Dart/Flutter SDK is unavailable.
- CI run 9735 (ID `49554447746`) was observed pending for the pre-final-artifact head. A new matching run for the final delivery head must be checked.
- Android build, native Xray parsing, device/TUN, live DNS/IP-leak and network behavior remain UNVERIFIED.

## Audit / next
- Xray remains IN PROGRESS; no later VPN core was started.
- Continue Xray configuration and runtime-path audit only after the final-head CI is inspected. Do not equate static validation with native Xray acceptance or operational filtering behavior.
