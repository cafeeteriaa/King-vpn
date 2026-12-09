# KING VPN — Traffic Transformation / Config Forgery (Session 033)

Date: 2026-12-08
Repository: `cafeeteriaa/King-vpn`
Branch: `main`

## Scope
Repair the malformed source splice in `lib/config_forgery_engine.dart`, restore a single coherent Xray configuration engine, and reconnect the previously added socket-option validator to the active full-outbound validation path.

## Root cause
A prior source replacement began at the `_validFullOutbound` declaration but replaced only part of its signature/body. The replacement text also contained a JavaScript replacement token sequence (`$'`) inside a regular-expression literal. The result inserted an unintended copy of the remaining source, left a truncated method in the active class, and duplicated runtime/profile class declarations and validation methods. Earlier source read-backs confirmed the malformed structure; they did not prove Dart compilation.

## Repairs
1. Reconstructed the engine from the intact class prefix and the later complete outbound-validation tail, removing the malformed splice and duplicate runtime/profile class copies.
2. Restored exactly one declaration each for:
   - `KingConfigProfileTransformationEngine`
   - `KingConfigRuntimeTransaction`
   - `KingConfigTransformationProfile`
3. Restored exactly one active `_validFullOutbound` and `_validFullTransportSettings`.
4. Reintroduced `_validFullSockopt` as a complete method and wired it into `_validFullOutbound`. It validates known boolean/integer/string fields and bounds while retaining unknown extension fields through JSON round-trip validation.
5. Restored the HTTPUpgrade/XHTTP/SplitHTTP rule that `Host` is supplied through the dedicated `host` field, not duplicated in custom `headers`. WebSocket validation is not changed by this rule.
6. Retained the Session032 TLS/ECH optional-default behavior and the explicit rejection of `allowInsecure: true`.
7. Added `test/test_config_forgery_engine_structure.py` to guard against duplicate declarations, detached sockopt validation, missing dedicated-Host validation, and truncated replacement fragments.

## Source verification
- Engine commit: `10b080c2401d630eb05a58f9ede42d53d09a475a`
- Engine blob after read-back: `10b468bf43a49b2b9c8d876beced7c902cd016c0`
- Engine size after repair: 150,602 characters / 3,374 lines.
- Structural read-back: one engine class, one runtime transaction class, one profile class; one sockopt validator, one full-outbound validator, and one full-transport validator.
- Structural guard test commit: `027b72876fa226ac8f473c35ad735bde600267d2`
- Test blob after read-back: `e9a57d797af3ce4bfed96e3e2abb9c12031ae32b`

## Verification status
- GitHub Actions run `48011490470` was observed in progress; the first source-repair validation step was still running when this report was prepared.
- Run `48011564416` for the structural-guard commit was pending and had not returned jobs yet.
- Dart/Flutter tests, Dart analysis, Android APK build, native-core runtime, device/TUN, DNS/IP leak, packet capture, and live-network tests are not claimed as passed.
- No filtering-bypass percentage, 100% success guarantee, or parity with an unavailable historical binary is claimed.

## Inventory reconciliation
The repository's 358-row transport inventory is not the separate 190-component target. A prior Library copy of the Session015 audit report records an older breakdown of 103 existing Xray config adapters, 82 incomplete components, and 5 items requiring independent engines. It explicitly says the exact names/specifications were absent from the Session014 archive. Session017's separate 190-variant batch test is not a 190-component implementation list. The current owner request uses 79 repair items plus 5 inaccessible items; no authoritative item-level list for that current 79/5 split was found in the repository or searched Library material. These historical counts must not be silently conflated. The nine native packet-hook entries remain accurately marked unsupported until a real, reviewed native adapter and tests exist. No item names or mappings are fabricated.

## Status
`SOURCE_SPLICE_REPAIRED / SINGLE_ENGINE_STRUCTURE_READBACK_VERIFIED / SOCKOPT_VALIDATOR_RECONNECTED / HTTPUPGRADE_HOST_RULE_RESTORED / STRUCTURE_GUARD_ADDED / CI_PENDING / RUNTIME_VERIFICATION_PENDING / ENGINE_NOT_COMPLETE`
