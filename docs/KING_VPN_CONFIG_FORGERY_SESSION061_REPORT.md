# KING VPN — Session 061: Xray Runtime Binding and DPI Evidence Consistency

Date: 2026-12-15
Repository: `cafeeteriaa/King-vpn`
Branch: `work/traffic-forgery-session020`
Code HEAD: `a7a796d23f285f60184406a1342c4ebb67993f87`
Baseline: `5b5b57cdd4d0338d222bbb2e8ff1e7635456ab8f`

## RCA and implementation

- Fixed the IPv6 STUN regression fixture from 40 to 44 bytes. An IPv6 XOR-MAPPED-ADDRESS response needs a 20-byte STUN header, 4-byte attribute header and 20-byte address value; production parser behavior was not changed by this test correction.
- Promoted the existing strict bidirectional tunnel evidence validator to a shared public helper and reused it in the live DPI/recovery tunnel-probe callback. It checks freshness, passed state, sample counters, bidirectional bytes, non-empty test reference and finite non-negative latency.
- Corrected Xray active-profile fingerprint matching. The connection path can win with either the reliability-normalized config or its pre-reliability fallback. Fingerprinting now models both candidates through the same final routing/NPV/error-log normalization. The reliability path includes `_reliableVpnCfg`, which can add DNS policy and local proxy inbounds. Active transformed state requires an exact generated-candidate fingerprint match and a difference from the corresponding baseline.
- Added a Dart regression test for deterministic reliability normalization and preservation of the app-owned SOCKS/HTTP proxy inbounds.

## Triple review

1. Technical: matched fingerprint candidate construction to both actual Xray `cfgTries` branches.
2. Security: DPI proof is rejected unless the shared evidence validator accepts freshness, counters, bytes, identity and latency.
3. Regression: existing fallback paths, DNS policy and proxy inbounds are retained; no VPN core, transport or protocol was removed.

## Verification and blockers

- One new Dart normalization regression test; existing Session 060 tunnel-evidence tests retained.
- Earlier CI #9851 at baseline `5b5b57c`: 649 tests passed, one IPv6 fixture failed. Dart analyzer and arm64 APK build completed successfully on that older commit.
- CI for final code HEAD `a7a796d23f285f60184406a1342c4ebb67993f87` is pending; no green result is claimed.
- Dart/Flutter SDK unavailable locally. Python unittest discovery was attempted but timed out; no local Python-suite pass is claimed.
- Android device/TUN, live Xray traffic, DNS/IP leak and CPU/RAM measurements remain UNVERIFIED.

## SHA-256

- `lib/main.dart`: `0b18141cf306e7be987266602bceaedba97d330c34ed9db8b40a7eb3c13d2922`
- `lib/king_unified_phase_adapters.dart`: `2b6b3aa0add9869dc2b850c0b3c37087a50f66a3b4ef127887e79369098057d5`
- `test/king_unified_phase_adapters_test.dart`: `9460672f68f09a31073aa693a64011ba7439fa2f18ffd94a46f49f8b35e95f7c`
- `test/dpi_engines_test.dart`: `7ffb9652a2f865c3748de6a45c3f1db4f8c2001513ed11f6e1beabd2f9116602`
- `KING_VPN_SESSION061.patch`: `8675d52e2b45930dde1e602e4ce5a944e543e4bd95cb810a58f33a9f67a4f8b1`

Status: `SOURCE_COMMITTED / CI_PENDING_EXACT_HEAD / LOCAL_DART_UNAVAILABLE / PYTHON_SUITE_TIMEOUT / DEVICE_AND_LIVE_NETWORK_UNVERIFIED / XRAY_IN_PROGRESS / MAIN_UNTOUCHED`
