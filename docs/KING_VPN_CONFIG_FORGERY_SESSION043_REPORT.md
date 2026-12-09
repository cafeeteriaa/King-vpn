# KING VPN Config Forgery — Session 043

## Scope
Xray Config Forgery only. The 190 Config Forgery components remain one engine scope; the owner's 75 incomplete and 5 inaccessible items are subsets of those 190, not separate engines.

## Integrated changes
- Added gRPC Host mapping: an explicit profile Host is serialized into Xray `grpcSettings.authority`; existing `serviceName`, `multiMode`, and extension fields are preserved.
- Strengthened full-config outbound validation: present tags must be non-empty strings and may not contain CR, LF, or NUL.
- Added full-tree uniqueness checks for optional tags within inbound and outbound collections. Duplicate or malformed existing tags now reject composition atomically rather than allowing ambiguous routing identity.
- Added regression coverage for gRPC Host mapping, duplicate outbound tags, malformed outbound tags, and duplicate inbound tags.
- Retained strict `outboundAdditions` decoding and its regression coverage from the previous work batch.

## Commits
- gRPC Host authority implementation: `30ab75147b8a370a8baf5e9ad151dd5895d71c21`
- gRPC regression test: `a564e550d989b600d234533086cb129af2e5d3a2`
- Tag validation and uniqueness: `c707cc5372427e1ef55213cf2371b1978514b073`
- Tag regression tests: `6e366b9bf953fe23065d4bccde0df6a21e8f535e`
- Control-character regex correction: `f157d3bab4cc71695f3698e32b284f7b02153c3e`

## Verification boundary
These are source changes and regression tests committed to the working branch. Do not mark the tests as passed until the latest GitHub Actions run completes successfully. No local Dart execution, Android device/TUN test, or live-network/DPI test is claimed.

## Remaining work
Continue auditing complete configuration composition, native Xray schema compatibility, adapter/runtime wiring, and the remaining component inventory. This session does not claim all 190 or the 75+5 subset are complete.
