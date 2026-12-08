# KING VPN — Traffic Transformation / Config Forgery (Session 031)

Date: 2026-12-08
Repository: `cafeeteriaa/King-vpn`
Branch: `main`

## Scope
Correct Xray TLS schema compatibility in the shared transport pipeline without weakening certificate verification or removing forward-compatible fields.

## Findings and changes
The previous pipeline validator diverged from Xray's native TLS JSON schema:
- `pinnedPeerCertSha256` was treated as a list, while Xray defines it as a comma-separated hexadecimal string.
- `verifyPeerCertByName` was not type-checked as a string.
- ECH was restricted to base64 only and required explicit TLS 1.3 min/max fields, rejecting valid DNS-discovery configuration and valid implicit TLS defaults.
- TLS server names were restricted to DNS hostnames, although Xray accepts IP literals too.

The validator now:
1. Accepts Xray's string forms for `pinnedPeerCertSha256` and `verifyPeerCertByName`, validating each supplied pin/name.
2. Rejects `allowInsecure: true` and malformed TLS boolean fields; peer certificate verification is not disabled.
3. Accepts ECHConfigList as base64 or supported DNS-discovery URI schemes (`https`, `h2c`, `udp`), including the documented `domain+` prefix.
4. Allows ECH when TLS versions are omitted (core defaults apply), but rejects explicitly incompatible version bounds.
5. Accepts DNS names and IP literals for TLS serverName.
6. Preserves unknown TLS extension fields through the existing deep-merge/JSON round-trip path.

## Commits
- Pipeline schema alignment: `82614bd64f5fb85dcabc69f5378159d791e60acb`
- ECH base64-plus parsing correction: `70a0b8e0f8a7c87d0a56b3381740c5d036b7468e`
- TLS/ECH regression tests: `7982e601d8bd07ae1b705c5383fb6ef15591e4e1`
- Base64-plus ECH regression vector: `d284fbb0274cbc0fcb5f4a3dcd7eedcff863cc5b`

## Verification
- All changed source/test files were fetched again from GitHub `main`; read-back content matched the committed content.
- GitHub Actions status must be read independently; no local Dart/Flutter test result is claimed.
- Android build, native-core runtime, device/TUN, DNS/IP leak, packet capture and live-network/DPI comparisons remain unexecuted.
- Configuration composition is not proof of traffic behavior or filtering-bypass parity.

## Sources consulted
- Xray TLS configuration documentation: https://xtls.github.io/en/config/transports/tls.html
- Xray-core TLS config schema: https://github.com/XTLS/Xray-core/blob/main/transport/internet/tls/config.go

## Status
`XRay_TLS_SCHEMA_ALIGNMENT_ADDED / CERTIFICATE_VERIFICATION_PRESERVED / ECH_DNS_DISCOVERY_SUPPORTED_AT_CONFIG_LAYER / REGRESSION_TESTS_ADDED / RUNTIME_VERIFICATION_PENDING`

This session does not claim the 190-item engine, the 79 repair items, or the five unavailable items are complete. Those targets remain unreconciled against an authoritative item-level specification.


## Errata — Session032 correction (2026-12-08)

The intermediate Session031 commits `82614bd` and `70a0b8e` contained malformed Dart source due to a replacement-string interpretation issue involving a literal `$'` sequence in a regular-expression pattern. The subsequent Session032 work restored the pipeline from the known-good Session030 blob and restored the config engine from its pre-Session031 blob, then re-applied the TLS changes safely. Use the Session032 commits and report as the current source of truth; do not use those intermediate Session031 blobs as a baseline. No Dart/Flutter test or runtime pass is claimed until CI/device verification completes.
