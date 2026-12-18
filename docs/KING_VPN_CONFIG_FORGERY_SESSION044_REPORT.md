# KING VPN Config Forgery — Session 044

## Scope
Xray Config Forgery. The 190 components are one engine scope; 75 incomplete and 5 inaccessible are subsets of that same scope.

## Changes in this batch
- Full-config validation now checks optional inbound and outbound tags for type, emptiness, control characters, and uniqueness within their respective collections.
- Full-config validation now checks inbound `streamSettings` using the existing Xray outbound transport/TLS structural validator, without replacing or normalizing the inbound subtree.
- Invalid inbound stream structures cause atomic rejection; existing source inbound/outbound configuration is preserved.
- Regression tests cover duplicate outbound tags, malformed outbound tags, duplicate inbound tags, and invalid inbound stream structures.
- Previous changes in this work batch also map explicit Host to gRPC `authority`, preserving existing service and extension settings, and strictly decode outbound additions.

## Commits
- Inbound/outbound tag validation: `c707cc5372427e1ef55213cf2371b1978514b073`
- Tag regression tests: `6e366b9bf953fe23065d4bccde0df6a21e8f535e`
- Control-character regex correction: `f157d3bab4cc71695f3698e32b284f7b02153c3e`
- Inbound stream validator: `56b68e7b828d2141a0461b89e9cf9a4bdaff6970`
- Inbound regression tests: `1208964dd5f80ea14a11f2c9e060f3b7ea83d375`

## Verification boundary
Source and regression tests are committed. GitHub Actions results must be checked against the final branch head; earlier runs were cancelled by subsequent pushes. No successful test, APK runtime, Android TUN, or live DPI result is claimed.

## Remaining
Continue the 190-component audit and implementation against actual code paths. No claim is made that the 190, or the 75+5 subset, are complete.
