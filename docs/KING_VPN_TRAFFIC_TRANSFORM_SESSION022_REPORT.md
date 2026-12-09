# KING VPN — Traffic/Config Transformation Session 022

## Scope
Xray configuration-transformation engine only. No later core was started.

## Source change
- `lib/config_forgery_engine.dart`
  - Tightened DNS resolver endpoint validation.
  - Resolver values containing ASCII control/space characters, DEL, or backslash are rejected before being accepted as an IP, hostname, or HTTPS resolver URI.
  - Existing DNS settings remain untouched when a supplied resolver list contains an invalid entry; the existing validation path reports INVALID instead of partially applying the list.

## Regression coverage
- `test/config_forgery_dns_endpoint_validation_test.dart`
  - Covers space, CR/LF injection, tab, and backslash in resolver endpoints.
  - Checks atomic rejection and preservation of existing DNS servers, query strategy, and extension fields.
  - Checks that ordinary IP and HTTPS resolver endpoints remain accepted.

## Commits
- Engine: `b91680837c3e11d4602bf63d36e5d38f43b52c16`
- Tests: `8d32fda73269a6f186af8caf89b8c065467c7b14`

## Verification
- GitHub read-back verification: pending report creation.
- Dart/Flutter test execution: NOT RUN in this session.
- Android build, native-core runtime, device/TUN, packet capture, and live-network/DPI testing: NOT RUN.
- No capability inventory status was promoted by this change.

## Audit
- Technical: resolver input validation strengthened at the config boundary.
- Security: control/whitespace, DEL, and backslash rejected in resolver endpoints.
- Regression: focused tests authored; execution pending.
- Delivery: PARTIAL. This does not represent completion of the 190-item engine, the 79 repair items, or the 5 blocked items. Native packet/TUN capabilities remain dependent on actual native implementation and platform verification.
