# KING VPN — Iranian Resource Catalog

## Active public feeds
- bootmortis/iran-hosted-domains — aggregate hosted-domain inventory. Its README attributes the dataset to ITO, Enamad, ADSL TCI, V2Fly, Iran Web and Mobile Festival, and a maintained custom list.
- V2Fly domain-list-community — category-ir plus all 15 category includes and the snapp list.
- liketolivefree/iran_domain-ip — direct domain inventory and IPv4 CIDR inventory.
- net2share/ir-resolvers — recursive DNS resolver candidates.
- Iran Web and Mobile Festival mirror — website, PWA and application URLs.
- ITO government registry mirror — domain, IPv4 and network columns.
- Enamad registry mirror — accredited business domains.

The raw feed endpoints were checked for successful retrieval on 2026-12-03. Feed membership is not proof of reachability or current Iranian hosting.

## Refresh, persistence and validation
Startup loads the last known-good cache and begins a background refresh. A 24-hour timer and due-check refresh keep it current. ETag and Last-Modified are used where supplied; one failed source never clears another source's data. V2Fly category includes are expanded from the fixed repository path. Domain and DNS resolver pages rotate using durable cursors, so the complete inventory is exercised over repeated automatic scans without one unbounded probe burst. CIDR inventory is retained for IP classification and route evidence; it is not expanded into an unrestricted subnet sweep. DNS candidates require the existing validated DNS response before promotion.

## Coverage boundary
No unrestricted public feed guarantees a complete real-time inventory of every Iranian website, DNS resolver, CDN edge or hosting address. The catalog combines maintained public inventories and existing app seeds; absolute 100% completeness cannot be proven from public feeds.
