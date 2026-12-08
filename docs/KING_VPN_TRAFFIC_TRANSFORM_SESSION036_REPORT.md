# KING VPN — Traffic Transformation / Config Forgery (Session 036)

Date: 2026-12-08
Repository: `cafeeteriaa/King-vpn`
Branch: `main`
Scope: Xray traffic-transformation/configuration path only.

## Integrated change

1. Added `KingTrafficTransformationEngine.applyRuntimeProfile` as the single Xray runtime-profile entry point. It preserves the established order: guarded per-variant transformations, then the canonical `_natApplyRuntimeTransformationProfile` / `KingConfigProfileTransformationEngine` path.
2. Routed `_natCfgRaw` through that entry point. Non-Xray configs still return unchanged; no later VPN core or existing transport was removed or disabled.
3. Kept named-preset resolution in the canonical Config Forgery Engine. A duplicate preset resolver was briefly explored and removed before final read-back, so the final source has one authoritative preset definition.

## Regression coverage added

In `test/dpi_engines_test.dart`:

- Runtime-path checks for `tls-chrome`, `alpn-modern`, `doh-cloudflare`, and `fragment-tiny`.
- A full runtime-adapter sweep now sends all 31 named profiles through `KingTrafficTransformationEngine.applyRuntimeProfile`, checks each resulting document with `KingXrayConfigCompatibilityEngine.isCompatible`, and asserts diagnostic metadata is stripped before Xray receives the config.
- Config-serialization checks for all 31 named traffic presets.
- Explicit caller fingerprint override precedence.
- Unknown named profiles must remain `UNSUPPORTED`, not silently treated as applied.
- Input configuration immutability is checked.

## GitHub source verification

- Runtime-path refactor commit: `4a1448ab02e37d641a2717448201fe870fc0b223`
- Canonical-preset cleanup commit: `794efcf89244d2fc01bb7e4145de4a973eafdfaa`
- Regression test commits: `be5cdaace5f7fa03ca642bb2f889e1a450ae853a`, `f01a130de238c1ccdb513ea96103c5f1dfb39549`, `6387bad72c23ba2ea3443984f4bb97a8196f6f95`
- Final engine read-back blob: `bb8792d2424198963bbb8607faee4ed5cc14e8c7`
- Final test read-back blob: `af11f02c5c87ab877c05bc5144f2d6769dd6d7a5`
- Engine, test and report were fetched again from `main`; the entry point, runtime sweep for all 31 profiles, canonical preset test, explicit override check and unknown-profile check were present.

## Validation status

- GitHub Actions run: `48019902287` (run 9204), status `in_progress` at last check.
- The workflow had completed checkout and was running `Validate source-repair guard`; Dart unit tests, analyzer and Android build had not yet run.
- Local Dart/Flutter execution is unavailable in this session.
- Android device/TUN, packet capture, DNS/IP leak and controlled live-network tests were not run.
- No DPI/filtering-bypass success rate or universal guarantee is claimed.

## 79 + 5 accounting

- This session consolidates the live named-profile entry point and adds regression coverage; it does not fabricate a reduction in the 79-item repair counter before CI evidence exists.
- The original 79-item list is a separate owner-defined sequence; it is not the 358-row transport registry or the 190-variant batch test.
- No separate authoritative names/specifications for the five inaccessible items were found in the prior supplied list. They remain unresolved rather than being guessed or mapped to unrelated unsupported registry entries.

## Status

`RUNTIME_PROFILE_ENTRYPOINT_CONSOLIDATED / 31_NAMED_PRESETS_RUNTIME_SWEEP_AUTHORED / CI_IN_PROGRESS / DART_EXECUTION_PENDING / DEVICE_AND_LIVE_NETWORK_UNVERIFIED / 79_5_RECONCILIATION_OPEN / ENGINE_NOT_COMPLETE`
