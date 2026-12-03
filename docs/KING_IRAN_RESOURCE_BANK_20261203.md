# KING VPN — Iranian Resource Bank Expansion

Date: 2026-12-03
Branch: `feat/king-iran-resource-bank-20261203`
Base: `feat/king-unified-network-engine-20261202`

## Implemented in source

- Expanded the persistent Iranian resource catalog from 8 to 13 configured feed endpoints (15 URL occurrences are not claimed; source IDs are the authoritative count).
- Added independently refreshed IPv4 and IPv6 lists from `farshidmousavii/iran-ip-ranges`.
- Added the daily RIPE-derived IPv4 list from `aminvakil/ir-ip-list`.
- Added the combined CIDR source from `arastu/iran_ip_ranges`.
- Added the RIPE Stat country-resource-list JSON endpoint as an additional independent IPv4/IPv6 source.
- Retained all previous Iranian domain, resolver, government/registry and community feeds.
- Changed refresh cadence from 24 hours to 6 hours. Existing ETag and Last-Modified conditional requests are preserved.
- Added separate IPv4 and IPv6 network inventories, family-aware validation, comma-separated CIDR parsing, persistence and source counts.
- A failed, empty, malformed or oversized feed does not replace that feed's last-known-good data. Feeds remain independently isolated.

## Tests added

- Source inventory presence and six-hour refresh cadence.
- IPv4 line/comma parsing, validation and deduplication.
- IPv6 parsing and family separation.
- Rejection of malformed prefixes and host-only addresses.

## Evidence boundary

The added public feeds were checked for repository/file availability during this change. Their contents are third-party data and are not independently certified as complete, live-routed or geographically exact. RIPE allocation/announcement data is not proof that every address is currently hosted or reachable in Iran.

This change expands and automatically refreshes the configured source bank. It does **not** claim exhaustive discovery of every Iranian source on the internet, and it does not claim that every address/domain has been verified by real network traffic. No scanner is promoted to VERIFIED by source-list ingestion.

## Verification still required

Exact-head GitHub Actions must run Flutter tests, analyzer and Android packaging. Real Iranian carrier tests, route correctness, and tunnel traffic verification remain separate requirements.