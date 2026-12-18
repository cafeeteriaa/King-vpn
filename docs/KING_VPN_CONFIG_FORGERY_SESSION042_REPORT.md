# KING VPN Config Forgery — Session 042

## Scope
Xray Config Forgery only. The 190 Config Forgery components remain the owner-defined scope; the 75 incomplete and 5 inaccessible items are components within that same scope, not separate engines.

## Changes committed
- `lib/config_forgery_engine.dart`: strict decoding of `outboundAdditions`. A non-list, non-object entry, or non-string object key now raises a field-specific `FormatException` instead of silently filtering requested additions. Nested JSON is cloned so caller-side mutation cannot alter an already validated profile.
- `test/config_forgery_engine_test.dart`: regression coverage for malformed collections, malformed entries, non-string keys, valid round-trip preservation, and nested-data isolation.
- `lib/config_forgery_engine.dart`: explicit Host profile values are now applied to Xray gRPC `grpcSettings.authority`, preserving `serviceName`, `multiMode`, and unrelated extension fields.
- `test/config_forgery_engine_test.dart`: regression test for gRPC authority transformation and preservation of existing settings.

## Commits
- Strict outbound-addition decoding: `1197a9301469b46dd0286c4ee24a8e8d440bf554`
- Outbound-addition regression tests: `c4afad703ac30d87afce19817419d3498e544354`
- gRPC Host authority implementation: `30ab75147b8a370a8baf5e9ad151dd5895d71c21`
- gRPC regression test: `a564e550d989b600d234533086cb129af2e5d3a2`

## Verification
- GitHub Actions is triggered by branch commits; execution result must be checked before declaring tests passed.
- No local Dart/Flutter runtime or Android device execution is claimed here.
- No live DPI/network equivalence claim is made.

## Remaining
This session does not claim completion of all 190 components or the 75+5 subset. Continue auditing actual Config Forgery paths, preserve all compatible behavior, add executable regression tests, and label unavailable integrations honestly.
