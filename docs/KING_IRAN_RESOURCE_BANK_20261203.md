# KING VPN — Iranian Resource Bank Expansion

Date: 2026-12-03
Branch: `feat/king-iran-resource-bank-final3-20261203`

## Implemented

- Expanded the persistent Iranian resource catalog to 16 configured feed endpoints, including the live RIPE Iran member directory.
- Added independently refreshed IPv4 and IPv6 lists from `farshidmousavii/iran-ip-ranges`.
- Added independently refreshed IPv4 and IPv6 country lists from `ravenscourt/xylem-ip-db`.
- Added the daily RIPE-derived IPv4 list from `aminvakil/ir-ip-list`.
- Added the combined CIDR source from `arastu/iran_ip_ranges`.
- Added the RIPEstat country-resource-list JSON endpoint as an independent ASN, IPv4 and IPv6 source. Its actual schema is `data.resources.asn`, `ipv4` and `ipv6`; the separate `country-asns` endpoint only reports summary counts and is not used as an ASN list.
- Retained all previous Iranian domain, resolver, government/registry and community feeds.
- Changed refresh cadence from 24 hours to 6 hours. Existing ETag and Last-Modified conditional requests are preserved.
- Added separate IPv4 and IPv6 network inventories, family-aware validation, comma-separated CIDR parsing, persistence and source counts.
- Failed, empty, malformed or oversized feeds do not replace that feed's last-known-good data.

- Added weekly automatic GitHub repository discovery for Iranian domain, DNS resolver and IP/CIDR feeds; discovery inspects bounded repository trees and imports only small, recognizable text/data files.
- Newly discovered source URLs and parsed records are persisted, then refreshed through the same six-hour feed cycle. Failed discovery requests do not erase existing data.
- Dynamic discovery is additive and capped at 100 discovered feeds; each search examines at most three repositories and two candidate files per repository.


## Separate operator / ISP / RIPE member directory

- Restored the 32-entry curated Iranian provider baseline (26 recovered from the earlier project inventory plus 6 additional sector members) in `lib/iran_operator_registry.dart`, independently of feed URL counts.
- Added live ingestion of the RIPE NCC Iran LIR directory. The live HTML response inspected on 2026-12-03 exposed 651 unique Iran-country member links; the parser accepts only `/ir/` member paths, extracts stable LIR slugs and names, and excludes foreign-country member links.
- RIPE LIR records are classified as `network_registry_member`, not automatically labelled as ISPs. Individual registrants and non-ISP organizations may also appear in the directory.
- The RIPE member directory is refreshed with the normal six-hour source cycle while the app is active and through Android WorkManager's six-hour best-effort periodic task. A one-off initial task runs at scheduling time. Android may defer background jobs under Doze, battery constraints, network loss or force-stop. New records and changed names are merged into a persistent registry; missing entries in a partial response do not delete previously stored records. Display counts deduplicate the RIPE names against curated names and aliases.
- Categories include mobile operators, fixed access, ISPs, telecom/infrastructure, datacenter, cloud and hosting.
- The catalog exposes this inventory through `KingIranResourceCatalog.operators` and `operatorCount`.
- Added RIPEstat's `country-resource-list?resource=IR` ASN array to the six-hour refresh cycle. ASN values are normalized (`AS<number>`) and persisted separately from IPv4/IPv6 prefixes.
- Added bounded RIPE RDAP ASN-holder enrichment: up to 24 ASNs per six-hour pass, at most three concurrent lookups, 30-day successful/no-organization cache, and 12-hour retry cooldown for transient failures. Registrant organization names are added as `asn_holder` records with their exact RDAP source URL and ASN alias.
- ASN-holder enrichment has a durable per-ASN checked/retry state so one unavailable RDAP record cannot starve the rest of the 862-ASN queue. The entire inventory is progressively enriched over successive scheduled passes.
- Partial discovery uses additive merge semantics; a partial update cannot replace or erase the 32-entry curated baseline or previously discovered RIPE members.
- Unknown ASN/CIDR/domain mappings are intentionally left unfilled rather than guessed. The 32 catalogued organizations are a baseline, not a claim that every licensed ISP or every network operator in Iran has been catalogued.
- The live RIPE country-resource-list response observed on 2026-12-03 reported 862 registered ASNs and 607 routed ASNs for Iran (query data timestamp 2026-12-01). The registry exposes `ripeMemberCount` for raw LIR entries, `asnHolderRecordCount` for ASN-holder organization records, and a deduplicated `operatorCount` for display. Internet Society's 2026 Iran report also lists 607 active networks. ASNs are network identifiers and must not be misrepresented as one-to-one ISP identities.

## Tests added

- Source inventory presence, six-hour foreground refresh cadence, six-hour Android WorkManager schedule, and seven-day GitHub discovery cadence.
- Classification of recognized feed paths and rejection of unrelated file types.
- IPv4 line/comma parsing, validation and deduplication.
- IPv6 parsing and family separation.
- 32-entry curated provider baseline, RIPE LIR HTML extraction and country filtering, deduplicated additive persistence, RIPE ASN schema parsing, RDAP organization extraction, and bounded enrichment retry behavior.
- Rejection of malformed prefixes and host-only addresses.

## Evidence boundary

The added public feeds were checked for repository/file availability during this change. The live RIPE Iran member directory was fetched and its 651 unique country-specific member links were counted; the RIPE country-resource-list response was inspected to validate its ASN/IPv4/IPv6 schema. Their contents are third-party data and are not independently certified as complete, live-routed or geographically exact. RIPE allocation/announcement data is not proof that every address is currently hosted or reachable in Iran.

This change expands and automatically refreshes the configured source bank and adds bounded, periodic GitHub repository discovery. It does **not** claim exhaustive discovery of every Iranian source on the internet, and it does not claim that every address/domain has been verified by real network traffic. No scanner is promoted to VERIFIED by source-list ingestion.

## Verification still required

Exact-head GitHub Actions must run Flutter tests, analyzer and Android packaging. The new parser, additive persistence, ASN-schema and background-scheduling guards are committed but have not yet been confirmed by a completed CI run. The new parser and persistence tests are committed but have not yet been confirmed by a completed CI run. Real Iranian carrier tests, route correctness, and tunnel traffic verification remain separate requirements.