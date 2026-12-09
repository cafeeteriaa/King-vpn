# KING VPN Config Forgery — Session 048

## Scope
Xray full-config composition and structural validation. This session does not switch cores or remove existing features.

## Integrated source change
`lib/config_forgery_engine.dart` now validates known root sections already present in the candidate full Xray config during final tree validation, not only root sections supplied by the current profile. This closes a validation gap where an unrelated outbound patch could otherwise pass while preserving malformed pre-existing DNS, routing, or policy structures.

The check is deliberately scoped to known sections (`log`, `dns`, `routing`, `policy`, `api`, `stats`, `metrics`, `reverse`, `observatory`, `burstObservatory`, `transport`, and `inbounds`). Unknown extension sections remain preserved and are not newly schema-rejected.

## Regression coverage
Added atomic-rejection tests for malformed pre-existing:
- DNS server URL values;
- nested Xray logical routing operator;
- policy levels object shape.

Each case asserts the composition status is invalid and the returned config is byte-for-byte JSON-equivalent to the original input.

## Commits
- Source: `a00932b673e7d0ece175aa764ea4bcc96b6854af`
- Tests: `fcda70bfb5c160bc8f4cdc68e4b9943844e873f8`

## Verification state
- GitHub Actions run: [#9290](https://github.com/cafeeteriaa/King-vpn/actions/runs/48217662094) — pending at report creation.
- Local Dart/Flutter test execution: not available/performed here.
- Android APK build, physical-device/TUN, DNS-leak, and live DPI/network tests: not performed.
- No runtime or production verification is claimed.

## Audit gates
KING-OODA, KIL, KILL, LOOP, RCA, RECOVER, VERIFY, GUARD, NO-REPEAT, PRIORITY, MEMORY, RESOURCE, SELFTEST, DELIVERY, TRIPLE-REVIEW, and FINAL-AUDIT remain tracked. Source and regression cases are authored; automated execution and runtime gates remain open.

## Next
Wait for CI, inspect any failures, then continue auditing Xray Config Forgery integration and its remaining unsupported components. Do not start sing-box before Xray's seven-package scope is complete.
