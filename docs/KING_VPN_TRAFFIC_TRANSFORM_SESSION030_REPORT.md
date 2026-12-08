# KING VPN — Traffic Transformation / Config Forgery (Session 030)

Date: 2026-12-08
Repository: `cafeeteriaa/King-vpn`
Branch: `main`

## Changes
1. `lib/king_transport_compatibility_pipeline.dart`
   - Source JSON cloning and baseline hashing are now guarded. Cyclic values, non-JSON values and invalid map keys return `INVALID` rather than throwing out of the config pipeline.
   - IP literal validation now uses Dart's platform `InternetAddress.tryParse` instead of a permissive IPv6 regex that accepted malformed literals such as `2001:::1`.
   - Commit: `017d48965fce55cdadfa08f18523e843961363e6`.

2. `test/king_transport_compatibility_pipeline_test.dart`
   - Adds malformed IPv6 rejection and valid IPv6 DNS server acceptance coverage.
   - Adds cyclic source input coverage and checks that invalid input does not claim runtime verification.
   - Commit: `bd6de54bb4ff53b864e7aba50a57a1a70cfec055`.

## Safety and preservation
- Invalid source input is rejected before candidate configuration creation.
- Existing transport composition and inactive transport preservation behavior are unchanged.
- `runtimeVerified` remains false for configuration serialization/composition.
- No packet-level manipulation or filtering-bypass guarantee is claimed.

## Verification
- Both changed files were fetched again from `main` and their contents matched the committed content.
- GitHub Actions status is checked separately; no test result is claimed until a completed successful run is returned.
- Local Dart/Flutter tests, Android build, native-core runtime, device/TUN, DNS/IP leak, packet capture and live-network/DPI comparisons remain unexecuted in this environment.

## Scope status
`PIPELINE_INPUT_HARDENING_ADDED / REGRESSION_TESTS_ADDED / RUNTIME_VERIFICATION_PENDING / 190_TARGET_NOT_RECONCILED`
