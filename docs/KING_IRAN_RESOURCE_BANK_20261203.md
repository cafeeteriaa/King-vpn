# KING VPN — Iranian Resource Bank Expansion

Date: 2026-12-03
Branch: `feat/king-iran-resource-bank-final3-20261203`

## Implemented

- Expanded the persistent Iranian resource catalog from 8 to 15 configured feed endpoints.
- Added independently refreshed IPv4 and IPv6 lists from `farshidmousavii/iran-ip-ranges`.
- Added independently refreshed IPv4 and IPv6 country lists from `ravenscourt/xylem-ip-db`.
- Added the daily RIPE-derived IPv4 list from `aminvakil/ir-ip-list`.
- Added the combined CIDR source from `arastu/iran_ip_ranges`.
- Added the RIPE Stat country-resource-list JSON endpoint as an additional independent IPv4/IPv6 source.
- Retained all previous Iranian domain, resolver, government/registry and community feeds.
- Changed refresh cadence from 24 hours to 6 hours. Existing ETag and Last-Modified conditional requests are preserved.
- Added separate IPv4 and IPv6 network inventories, family-aware validation, comma-separated CIDR parsing, persistence and source counts.
- Failed, empty, malformed or oversized feeds do not replace that feed's last-known-good data.

- Added weekly automatic GitHub repository discovery for Iranian domain, DNS resolver and IP/CIDR feeds; discovery inspects bounded repository trees and imports only small, recognizable text/data files.
- Newly discovered source URLs and parsed records are persisted, then refreshed through the same six-hour feed cycle. Failed discovery requests do not erase existing data.
- Dynamic discovery is additive and capped at 100 discovered feeds; each search examines at most three repositories and two candidate files per repository.

## Tests added

- Source inventory presence, six-hour refresh cadence and seven-day discovery cadence.
- Classification of recognized feed paths and rejection of unrelated file types.
- IPv4 line/comma parsing, validation and deduplication.
- IPv6 parsing and family separation.
- Rejection of malformed prefixes and host-only addresses.

## Evidence boundary

The added public feeds were checked for repository/file availability during this change. Their contents are third-party data and are not independently certified as complete, live-routed or geographically exact. RIPE allocation/announcement data is not proof that every address is currently hosted or reachable in Iran.

This change expands and automatically refreshes the configured source bank and adds bounded, periodic GitHub repository discovery. It does **not** claim exhaustive discovery of every Iranian source on the internet, and it does not claim that every address/domain has been verified by real network traffic. No scanner is promoted to VERIFIED by source-list ingestion.

## Verification still required

Exact-head GitHub Actions must run Flutter tests, analyzer and Android packaging. Real Iranian carrier tests, route correctness, and tunnel traffic verification remain separate requirements.