# KING VPN Config Forgery — Session 049

Date: 2026-12-09
Scope: Xray Config Forgery / full configuration structural validation.
PR: #150 (draft, open, not merged).
Branch: `work/traffic-forgery-session020`.

## Changes

- Added structural validation for object-form Xray DNS nameservers. Checks required non-empty address, address syntax, port range, client IP, string metadata, supported query strategy values, boolean flags, string-array policy fields, timeout and serve-expired TTL ranges.
- Expanded supported DNS endpoint schemes in the string resolver validator to include Xray's TCP/TLS/QUIC and local TCP forms while retaining HTTPS and HTTPS+local.
- Tightened DNS root option validation, including query strategy, client IP, script, boolean flags, expired TTL and host-map value shapes.
- Unknown extension keys are preserved; the new checks apply to known Xray fields.
- Added regression coverage for malformed object-form servers, malformed hosts mappings, non-array policy values, atomic rejection, and extension-field preservation.
- Fixed the signed 64-bit numeric upper-bound literal in the profile decoder and added a regression test.

## Relevant commits

- `12cb8c4d5ca3f78d474de8908bc1378f2941a23d` — numeric boundary compile fix.
- `7d0b48a182d9954999ac162207cbf3836a117908` — numeric boundary regression test.
- `4c6c1dec108ae732636a419047f288bec3823438` — initial DNS nameserver object validation.
- `5134b5c495daa1ee0dec380954a842cc42ff93e3` — DNS object validation tests.
- `340e37092486bbfb69e53ce2d75848a5a33b48a7` — DNS address and host-map validation.
- `d35635a0af06500f70750a8b6256fa8cf9b35a50` — malformed hosts mapping test.
- `586d9e727b9c4249d397d1d61af36e0e43340214` — enforce DNS string-array shapes.

## Verification status

- Automated CI has not yet completed for the current branch head. Runs were repeatedly cancelled or queued while successive commits were pushed; no passing result is claimed.
- The previous CI run #9291 failed; its failure was addressed by the numeric literal correction, but a successful rerun is still required.
- No local Dart/Flutter test, Android APK, device/TUN, DNS-leak, or live-network/DPI test is claimed.
- Structural validation is not equivalent to successful parsing by the native Xray binary or successful network operation.

## Audit / next work

- Keep the Xray-only scope; do not begin the next VPN core.
- Continue auditing remaining Config Forgery components against the actual source and Xray versioned schema. Do not invent missing component names or claim the requested 190-component inventory complete without a canonical inventory.
- Run the full CI once the queue clears, inspect failures, then perform the technical, security, and regression reviews.
- Preserve all existing and unknown extension fields; do not claim universal filtering bypass.
