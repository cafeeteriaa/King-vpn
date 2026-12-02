# KING VPN continuation checkpoint

Updated: 2026-12-02

## Repository and verified starting state

- Repository: `cafeeteriaa/King-vpn`
- Active VPN development stack: PR [#125](https://github.com/cafeeteriaa/King-vpn/pull/125)
- Development branch: `feat/king-config-forgery-stack-20261201`
- Parent SHA before this fix: `c8bc0a6bf49b5fcd6ef439e4bcb68148d8b3e5cf`
- Fix branch: `fix/king-gateway-mtls-redirect-guard-20261202`
- The fix branch is created from the exact PR #125 head above.
- `main` was not modified and no PR was merged.
- No active GitHub Actions runs were present at the pre-write inspection.

## Change in this checkpoint

- Harden the owner-authenticated HTTPS/mTLS gateway client in `lib/king_gateway_client.dart`.
- Disable automatic redirects on every gateway request and set the per-request redirect limit to zero.
- Reject every HTTP 3xx response before parsing its body; drain the response under the existing timeout and return a typed gateway error.
- Add a Dart regression for 300/301/302/303/307/308 success classification.
- Add Python source guards proving that redirect following is disabled and 3xx rejection happens before JSON body decoding.
- No credentials, private keys, tokens, or personal data are added to source, tests, logs, or this checkpoint.
- No VPN core, endpoint inventory, IP range, port, NAT/IP Clean source, cursor, or scanner capability is removed or reduced.

## Evidence and validation

- Starting PR #125 head: `c8bc0a6bf49b5fcd6ef439e4bcb68148d8b3e5cf`.
- Starting exact-head CI: [run #7513](https://github.com/cafeeteriaa/King-vpn/actions/runs/46830807015), completed successfully for `c8bc0a6bf49b5fcd6ef439e4bcb68148d8b3e5cf`; its job steps report unit tests, Dart analyzer, ARM64 release build, source ZIP packaging, and artifact uploads successful. This is baseline evidence only, not validation of this fix.
- Dart SDK documents automatic redirects as enabled by default and specifies that GET/HEAD redirects are followed, with 303 also applicable to POST: https://api.dart.dev/dart-io/HttpClientRequest/followRedirects.html
- CI for this fix branch is pending creation by the Draft PR. Do not mark the new code TESTED/VERIFIED until the exact-head run finishes.
- No device, carrier, TUN data-plane, DNS-leak, IPv4/IPv6, failover, CPU, or battery verification is claimed.

## Open issues

1. Confirm the new Python source guards, Dart tests, analyzer, and ARM64 build on the exact fix head.
2. Keep the gateway mTLS identity restricted to the configured HTTPS origin; any future redirect support must require an explicit origin allowlist and a new TLS client-auth decision.
3. Real FRR adjacency plus bidirectional TUN traffic must still be verified on a controlled gateway and device.
4. Real Iranian carrier, domestic/global reachability, DNS-leak, IPv4/IPv6 and battery tests remain outstanding.

## First next action

Inspect the Draft PR's exact-head GitHub Actions run. If a test or build fails, retrieve the failed job log and repair the actual cause without suppressing tests or weakening the mTLS policy.
