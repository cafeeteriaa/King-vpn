# KING VPN — Traffic/Config Transformation Session 023

## Scope
Xray configuration engine and complete outbound composition validation only. No later core was started.

## Source change
- `lib/config_forgery_engine.dart`
  - Added conservative validation for recognized `streamSettings.sockopt` fields before accepting a complete outbound.
  - Type/range checks cover boolean controls, socket mark, keepalive, user timeout, MSS, window clamp, tproxy mode, dialer proxy tag, interface, and TCP congestion identifier.
  - Unknown sockopt extension fields are preserved and remain JSON-round-trippable; they are not discarded or treated as known Xray behavior.
  - Invalid known values reject the full composition atomically instead of partially changing the outbound.

## Regression coverage
- `test/config_forgery_sockopt_validation_test.dart`
  - Invalid boolean, mark range, keepalive range, MSS range, tproxy mode, empty dialer tag, and congestion token cases.
  - Valid socket options merge with pre-existing values.
  - Unknown nested extension fields survive composition.

## Commits
- Engine: `092600cb89e41b0aadb27dfbe85990077adb6731`
- Tests: `2d0cef3238dc6e4d741898023a14f8b3959b184d`

## Verification
- GitHub read-back verification: pending report creation.
- Dart/Flutter test execution: NOT RUN in this session.
- Android build, native-core runtime, device/TUN, packet capture, and live-network/DPI testing: NOT RUN.
- No capability inventory status was promoted by this change.

## Audit
- Technical: complete outbound composition now validates recognized sockopt values.
- Security: malformed values are rejected before merge is committed.
- Regression: focused tests authored; execution pending.
- Delivery: PARTIAL. This does not complete the 190-item engine, the 79 repair items, or the 5 blocked items. Native packet-level controls remain unavailable until an actual native adapter and platform evidence exist.
