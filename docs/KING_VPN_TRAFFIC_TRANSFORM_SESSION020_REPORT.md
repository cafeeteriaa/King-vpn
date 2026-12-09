# KING VPN — Traffic Transformation / Config Forgery (Session 020)

## Scope
Xray transport configuration validation. This is a source-level compatibility and input-safety improvement; it does not claim live DPI bypass or wire-level impersonation.

## Changes committed
- `lib/config_forgery_engine.dart`: full-config validation now checks `httpupgradeSettings`, `xhttpSettings`, and `splithttpSettings` header maps for string-only names/values, valid HTTP header tokens, and CR/LF/control-character safety. Their paths must be absolute-path strings and pass the existing safe-header-value validator.
- `test/config_forgery_engine_test.dart`: regression coverage for CR/LF-injected headers and malformed paths across all three transport families. Tests assert atomic rejection and preservation of the original outbound tree.

## Preservation
No existing transport, capability, or profile was removed or disabled. Unknown fields continue to be preserved by the existing JSON merge/round-trip contract; the new checks only reject unsafe values in recognized HTTP-like fields.

## Verification
GitHub writes were read back for verification. Dart/Flutter test execution, Android build, native-core integration, device/TUN tests, packet captures, and live-network DPI testing were not available in this repository-write session. Therefore runtime status remains pending and no bypass percentage or universal success is claimed.

## Status
`SOURCE_CHANGE_COMMITTED / REGRESSION_TEST_ADDED / EXECUTION_PENDING / ENGINE_NOT_COMPLETE`
