# KING VPN — Traffic Transformation / Config Forgery (Session 032)

Date: 2026-12-08
Repository: `cafeeteriaa/King-vpn`
Branch: `main`

## Scope
Correct Xray TLS optional-default handling in both the full configuration validator and the transport compatibility pipeline, without weakening certificate verification.

## Findings
Xray's TLS JSON schema treats several optional string settings as empty by default. Rejecting those empty values can reject otherwise valid configurations. Xray also documents:
- `serverName` may be empty (inferred from outbound address), a DNS name, an IP literal, or the special `FromMitM` value.
- IPv6 server names are written in square brackets.
- `verifyPeerCertByName` and `pinnedPeerCertSha256` are optional strings; multiple values are comma-separated.
- `echConfigList` may be empty/unset, base64, or a DNS-discovery URL; an explicit TLS version bound incompatible with ECH remains invalid.

## Changes
1. Restored `lib/king_transport_compatibility_pipeline.dart` from the known-good Session030 blob (`40a4b8934cd839c5450ccff2c9f3537c892dfae2`) after identifying malformed intermediate source in Session031. Rebuilt the TLS validator as a bounded function replacement, preserving the original rest of the pipeline.
2. Restored `lib/config_forgery_engine.dart` from the pre-Session031 blob (`dccfaeb90d324ab0e684197fe1103e97bb7f6cac`) and reapplied only the targeted TLS-default validation changes.
3. Both full-config validation copies now allow empty optional TLS defaults, `FromMitM`, and bracketed IPv6 server names.
4. The transport pipeline accepts empty optional TLS defaults and IP-address ECH DNS-discovery endpoints.
5. `allowInsecure: true` remains rejected; no certificate-verification bypass was introduced.
6. Unknown TLS extensions and existing configuration data remain preserved by the existing JSON merge/round-trip logic.
7. Both full-config validator copies explicitly reject `allowInsecure: true`; a regression test covers the fail-closed behavior.

## Corrective disclosure
The Session031 source edits used a JavaScript string replacement whose replacement text contained the sequence `$'` inside a regular-expression literal. JavaScript interpreted that sequence as a replacement token, inserting an unintended copy of the remaining source into the files. This affected intermediate versions of both TLS-related Dart files. The affected files have now been restored from known-good Git blobs and the changes re-applied using exact segment replacement. The current `main` read-backs match the intended source byte-for-byte. The intermediate commits `82614bd`, `70a0b8e`, and `c5445f2` must not be used as source baselines; the corrective commits below supersede them.

## Commits
- Restore and correct config engine: `e166a0ed7865d655fcbf42547f099c7edfd98c1a` (follow-up trust-boundary fix: `ac8fd0536e5c155c0a5d41933c6b69121e0d0b90`)
- Restore and correct transport pipeline: `e71f1dbc437f19770636ba413c3fd6731b7feede`
- Pipeline regression tests: `711ab1a31c1ad36bdd7055ca7328309841591cdf`
- Full-config TLS regression tests: `a23d4b20e769d1e1b5daf112d01da69a5858784a`

## Read-back verification
- `lib/config_forgery_engine.dart`: blob `5c583626f93994d71805c56eb6549e2afd2eb61f`, 292,079 characters; fetched content exactly matched the committed content.
- `lib/king_transport_compatibility_pipeline.dart`: blob `90724669b6f0d90e289342ecd90a4aa202f914bc`, 13,550 characters; fetched content exactly matched the committed content.
- `test/king_transport_compatibility_pipeline_test.dart`: blob `5c643cc7a90984628e0198f611dab1cea1210938` (see GitHub read-back for canonical blob).
- `test/config_forgery_tls_optional_defaults_test.dart`: blob `c61cccb3468987e6721fb06059bdfe1d5008d8b9`; fetched content exactly matched the committed content.

## Verification status
- GitHub Actions run `48009020576` was pending at report time; the jobs endpoint returned no job records yet.
- Dart/Flutter test execution, analyzer, Android build, native-core runtime, device/TUN, DNS/IP leak, packet capture, and live-network compatibility tests are not claimed as passed.
- These changes prove only source-level validation behavior; they do not prove DPI bypass, filtering-bypass parity, or a 100% connection rate.

## Current status
`Xray_TLS_OPTIONAL_DEFAULTS_CORRECTED / FROM_MITM_AND_IPV6_ACCEPTED / ECH_IP_DISCOVERY_ACCEPTED / CERTIFICATE_VERIFICATION_PRESERVED / SOURCE_READBACK_VERIFIED / CI_PENDING / RUNTIME_VERIFICATION_PENDING`

The owner's 190-component target, its 79 repair subset, and five inaccessible items remain unreconciled against an authoritative item-level list. No count or completion claim is fabricated.
