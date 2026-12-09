# KING VPN — Traffic Transformation / Config Forgery (Session 029)

Date: 2026-12-08
Repository: `cafeeteriaa/King-vpn`
Branch: `main`

## Scope
Continue the Xray configuration/transport compatibility work without removing existing profile fields, inactive transport blocks, or legacy paths.

## Changes committed
1. `test/king_transport_capability_inventory_test.dart`
   - Adds regression guards for unique capability IDs.
   - Ensures nine native packet-hook inventory entries remain `UNSUPPORTED` until a real native adapter is connected.
   - This test prevents false status promotion; it does not implement native packet manipulation.
   - Commit: `0e8432e944a973d1a6863545ea10f87c36391697`.

2. `docs/KING_VPN_TRAFFIC_TRANSFORM_CAPABILITY_AUDIT_2026-12-08.md`
   - Corrects the source inventory count to 358 rows / 358 unique IDs after a multiline constructor was missed by the first line parser.
   - Records the new regression guard.
   - Commit: `ffd20ff9054efe614ff670185eed5d079ce2b826`.

3. `test/king_transport_compatibility_pipeline_test.dart`
   - Extends direct pipeline tests for selected-outbound isolation, preservation of inactive transport blocks and unknown root extensions, and atomic rejection of unknown transport names.
   - Commit: `cd78b9be104164ab259759b067742cee2b5a58f9`.

## Read-back verification
All three committed files were fetched again from `main`; the latest test file and corrected audit were verified against the committed content.

## Important scope distinctions
- The repository contains 358 transport capability inventory rows. This inventory is not the user's separate 190-component target list.
- The exact 190-item source list, the 79 repair subset, and the five unavailable item identities are not yet present as an authoritative, machine-readable list in the inspected repository files. No guessed mapping or completion claim is made.
- The existing `KingTransportCompatibilityPipeline` is wired into the NAT/Xray config path, but it composes and validates JSON. Its `runtimeVerified` remains false.
- The nine `UNSUPPORTED` entries are not assumed to be the same as the user's five unavailable items.
- Native packet-level controls require a real native adapter, lifecycle ownership, platform tests and packet-level evidence. They are not represented as implemented by Dart-only inventory changes.

## Validation status
- GitHub read-back: passed for the changed files.
- GitHub Actions for the latest inventory-test commit was pending at last poll, with no jobs returned.
- The new/extended Dart tests were not run locally; Dart/Flutter SDK is not available in the editing environment.
- Android build, native-core runtime, device/TUN, DNS/IP leak, packet capture, live-network and DPI comparison tests were not run.
- No percentage or 100% filtering-bypass guarantee is claimed.

## Status
`PARTIAL_IMPLEMENTATION / INVENTORY_GUARD_ADDED / PIPELINE_REGRESSION_TESTS_EXTENDED / DART_AND_DEVICE_VERIFICATION_PENDING / 190_TARGET_NOT_RECONCILED`
