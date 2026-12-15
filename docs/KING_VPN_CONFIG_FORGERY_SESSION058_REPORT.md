# KING VPN — Xray Diagnostic Privacy Hardening Session 058

Date: 2026-12-15
Repository: `cafeeteriaa/King-vpn`
Branch: `work/traffic-forgery-session020`
Baseline: `00ff2a4be41b7be0e00d14d94c7665cf360b20da`
Final code HEAD: `0a7aac69e45915e531a18e02202e87a7be327a8f`
Scope: runtime diagnostic privacy and credential redaction; Xray phase only.

## OODA / RCA

Review of Session 057 found two follow-on weaknesses in the sanitization pipeline: the generic key/value pass could reprocess the first redaction marker, and the HTTP header matcher was limited to three authentication schemes. Cookie headers with multiple semicolon-separated values and explicit API-key headers were not covered as complete units.

## Implementation

- Made the HTTP-header redaction marker quoted so the subsequent generic key/value sanitizer treats it as an already-redacted value, not a partial token.
- Expanded matching to any Authorization / Proxy-Authorization scheme, including Negotiate and NTLM, rather than a hard-coded list of schemes.
- Redacts folded HTTP header continuation lines while preserving the next unrelated header.
- Leaves an empty Authorization header unchanged.
- Added complete-header redaction for Cookie, Set-Cookie, X-API-Key and X-Auth-Token, including multi-cookie values and Set-Cookie attributes.
- Added four additional regression tests covering nonstandard/folded auth, empty auth and NTLM, Cookie/Set-Cookie, and API-key/auth-token headers.
- No VPN connection behavior, profile capability, protocol, transport, core, runtime callback, or existing repair path was removed or disabled.

## Three reviews

1. Technical: specific header matching runs before generic key/value redaction; folded continuation lines are consumed only when indented; empty values do not match.
2. Security: full credential-bearing header values are replaced, including multi-value cookies and unknown auth schemes. Tests check secret absence and preservation of adjacent request IDs.
3. Regression: existing URI, token, UUID and structured key/value redaction paths remain in place. The redaction marker is stable through the second pass.

## Verification

- Eight new Dart regression tests now cover Basic, Digest, proxy Bearer/structured values, ordinary text preservation, Negotiate/folded lines, empty/NTLM, Cookie/Set-Cookie and X-API-Key/X-Auth-Token.
- A JavaScript regex-equivalence harness was run for six representative inputs (Basic, Digest, folded Negotiate, NTLM, empty header, structured proxy authorization); all six expected outputs matched. This is a local logic simulation, NOT a Dart/Flutter test.
- Cookie/Set-Cookie and explicit API-key header cases were added to Dart tests but are not yet executed.
- GitHub Actions run #9831 (run ID `49594035894`) is queued for the latest branch push at time of recording. No CI pass is claimed.
- Local Dart/Flutter SDK execution is unavailable in this environment.
- Android device/TUN, native Xray parse, live DNS/IP-leak, real traffic, and CPU/RAM measurements remain UNVERIFIED.

## Delivery SHA-256

- `lib/self_repair_policy.dart`: `1ad1c29b9fca48e765812adf124f4581d3809f35d231db639dc0d003d8d88d03`
- `test/self_repair_policy_test.dart`: `520d71b269c6b8633c2ce7fb6b5021fad924de8f88074e416423064ecfab18d9`
- `KING_VPN_SESSION058.patch`: `a817296f2014bd13b7f94d1ff64e3c927981bebe7a6e5bc9fd65e02e377dea5a`

## Status

`SOURCE_COMMITTED / CI_QUEUED / DART_TESTS_PENDING / DEVICE_AND_LIVE_NETWORK_UNVERIFIED / XRAY_IN_PROGRESS / NO_LATER_CORE_STARTED / MAIN_UNTOUCHED`
