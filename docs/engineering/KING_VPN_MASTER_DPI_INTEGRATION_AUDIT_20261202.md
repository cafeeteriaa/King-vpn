# KING VPN — Master DPI / Anti-Censorship Integration Audit
Date: 2026-12-02

## Scope and guardrails

This audit continues the owner-supplied MASTER DPI, ANTI-CENSORSHIP & TRANSPORT CAPABILITY INTEGRATION prompt. It is an evidence ledger, not a declaration that the entire inventory is implemented.

- No new VPN core may be added. Existing runtime cores and adapters only.
- Preserve all existing features, settings, source records, scanner cursors and user data. No removal or artificial product limits.
- Do not turn inventory names, config JSON, parser success, DNS/TCP reachability, or a generic byte counter into runtime verification.
- Destructive packet manipulation, third-party disruption, route hijacking and covert exfiltration remain isolated-lab/defensive research only.
- Keep main untouched; changes are stacked on the active Config Forgery development line.

## Repository baseline inspected

- Repository: `cafeeteriaa/King-vpn`
- Integration base: `feat/king-config-forgery-stack-20261201`
- Config Forgery source: `lib/config_forgery_engine.dart` (100,357 characters at inspection)
- Source registry: `lib/king_engine_sources.dart` (27,413 characters at inspection)
- Source-registry tests: `test/king_engine_sources_test.dart`
- Owner capability inventory: `docs/KING_VPN_MASTER_DPI_TRANSPORT_SPEC.md`
- Related active work: PR #121 (Xray transformation/discovery), PR #125 (Config Forgery), PR #120 (Net Melli / negotiated transformation), PR #127 (mTLS redirect hardening).

## Verified source-registry inventory

The online `KingEngineServerSource` registry contains 13 records at this baseline. Counts below are by the explicit `engineIds` membership in those records; a mixed feed can legitimately be counted for more than one parser/core.

| Engine ID | Registered online source records |
|---|---:|
| sing_box | 10 |
| hysteria2 | 4 |
| shadowsocks | 4 |
| xray | 2 |
| openvpn | 1 |
| wireguard | 1 |
| amneziawg | 0 |
| nthlink / Leaf | 0 |

This does **not** meet the requested 50+ independently validated sources per core. The shortfall must not be hidden by duplicating URLs, counting mirrors as independent publishers, or adding unverified endpoints. The current source model supports HTTPS feeds and several profile formats, but feed existence, parser compatibility, endpoint quality, and a working tunnel are separate evidence levels.

### Required source expansion work

For each retained core, build a provenance-backed source manifest with:
1. Stable source ID and canonical publisher/project.
2. Exact HTTPS endpoint and declared content format.
3. Supported engine IDs and parser version.
4. Publisher refresh cadence only when explicitly stated.
5. Last successful fetch, parse count, failure reason and stale-state metadata.
6. Cross-feed deduplication without deleting the original source record.
7. Offline export/import and durable last-known-good profiles.
8. Source trust classification; untrusted public configs must never be treated as safe or working merely because they parse.

Do not claim 50 sources until 50 distinct, live, parser-compatible source endpoints have been independently inspected. If a protocol has fewer, report the actual count and preserve the gap.

## Core/runtime integration boundary

PR #120 explicitly records that Xray is the only core with an existing Android connection path in that integration snapshot. sing-box/libbox, Hysteria 2, WireGuard/AmneziaWG and OpenConnect still require native bridge/runtime integration and evidence; Shroudly, ByeDPI and PowerTunnel are not selectable as executable helpers until their actual helper processes are connected. This baseline must be rechecked against the current branch before implementation claims.

The seven owner-priority cores must be represented independently in the source registry and connection UI where a real runtime exists:
- Xray
- Hysteria 2
- sing-box
- Shadowsocks
- WireGuard
- AmneziaWG
- nthLink / Leaf

A source parser is not a core. A UI choice is not a core. An Adapter is not operational until it invokes the actual existing runtime and reports feature-scoped evidence.

## Connection-source acceptance contract

The intended four choices remain ordered and distinct:
1. Online — refresh from registered online sources.
2. Offline — use imported/cached profiles from the app's offline store.
3. Personal Server — import/select user-owned profiles in the personal folder.
4. Personal Folder Discovery — enumerate and validate servers already present in the personal folder.

These labels must not collapse into one boolean such as `offlineOnly`. Each mode needs explicit source selection, persistence, validation, fallback semantics and UI state. Discovery must never silently upload personal-folder content to a public source.

## Global / domestic network detection

The scanner must maintain separate global and domestic reachability evidence sets. A single DNS lookup, ping, captive-portal check, or TCP connect is insufficient to classify a path as usable. Record:
- interface and network generation (Wi-Fi/cellular/other);
- IPv4 and IPv6 independently;
- resolver and route evidence;
- HTTPS request/response evidence to multiple independent targets;
- latency, loss, timeout and stability windows;
- confidence and expiry of each observation;
- whether evidence was obtained direct or through the tunnel.

Net Melli selection must prioritize verified domestic reachability when global routes fail, while preserving a route back to global mode when independent probes recover. Never report a domestic route as useful without a reachable destination and validated traffic.

## Country catalogue and server filtering

Country names must be a complete ISO 3166-1 country/territory catalogue with stable alpha-2/alpha-3 identifiers, localized display names and a search index. Country filtering must use grounded endpoint metadata or an explicit probe/geolocation result; never infer country from a feed name or user-selected filter. Unknown locations stay unknown. A country filter must constrain the actual server query, not merely filter display labels.

## Three-pass review of this audit

1. **Technical architecture review:** confirmed that source records, parsing, runtime cores, and tunnel evidence are separate layers; counts above are computed from the actual registry.
2. **Security / stability review:** public feeds remain untrusted; source fetches must retain HTTPS and destination validation; personal-folder discovery is local-only; no destructive packet operations are enabled.
3. **Final consistency review:** counts sum to the 13 registered records; no 50+ source claim is made; no new VPN core is proposed; no runtime/device/production verification is claimed.

## Next implementation sequence

1. Reconcile this branch with the latest heads of PRs #121/#125/#120 before editing shared files.
2. Add/repair executable four-mode source selection and persistence without changing existing defaults.
3. Add complete ISO country metadata and make filtering affect the actual discovery query.
4. Complete global/domestic evidence aggregation and Smart Pilot handoff.
5. Expand source provenance and parser coverage for the seven named cores; never fabricate the 50+ target.
6. Integrate only already-present native runtimes; explicitly report missing bridges rather than substituting placeholders.
7. Add tests for source-mode isolation, offline persistence, personal-folder privacy, country filtering, network-generation invalidation, IPv4/IPv6, and rollback.
8. Run three reviews on code diffs, full CI, APK build, and device/operator tests separately.
9. Build the final ZIP from exactly the validated commit.

## Current status

- Audit document: IMPLEMENTED (this commit).
- Three reviews: completed for this document only; not a substitute for three reviews of subsequent code changes.
- Runtime implementation: not claimed by this document.
- Tests / analyzer / APK / device / live tunnel / production: not run by this document.
- Main branch: unchanged.
