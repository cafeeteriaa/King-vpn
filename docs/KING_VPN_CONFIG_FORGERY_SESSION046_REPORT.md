# KING VPN Config Forgery — Session 046

## Scope
Continued the Xray Config Forgery full-config validation work on the existing draft PR branch. Main branch remains unchanged; no merge was performed.

## Implemented
- Logical routing rules now recursively validate their nested rules instead of accepting arbitrary map-shaped children.
- When a logical rule declares an operator, only Xray logical operators `and` and `or` are accepted.
- A logical rule must contain a nested `rules` list.
- Routing balancers are validated as a list of objects.
- Optional balancer tags must be non-empty, control-character-free, and unique within the balancer list.
- Optional balancer selectors must be strings or string lists; optional strategy values must be maps.
- Unknown extension keys remain preserved through JSON round-trip; no normalization or deletion was introduced.

## Regression coverage
- Added a nested logical rule containing an invalid operator and invalid nested selector value; full-config composition must reject it.
- Existing tests cover malformed root routing rule types, selectors, outbound tags, nested-rules container types, valid routing rules, extension preservation, and atomic rollback.

## Commits
- Source: `9e3640971b28ed69b3d78269a29ce0be7e73fc2a`
- Tests: `d5f34570f85fbf07d1f2adcdf9657f8a48fb8ce7`

## Verification status
- Source and regression test commits were accepted by GitHub on `work/traffic-forgery-session020`.
- CI for the final test commit has not yet been observed to complete.
- No local Dart/Flutter test execution was available.
- Android device, TUN, live network, and DPI behavior remain unverified.
- These checks improve configuration integrity; they do not establish successful bypass against any specific filtering system.

## Audit labels
KING-OODA: inspect the just-added routing validator and extend the same validation recursively.
KIL/KILL: reject malformed nested routing and balancer data; do not silently coerce it.
LOOP/RCA: nested logical rule validation is recursive; invalid composition retains the original config.
RECOVER/VERIFY: regression coverage added; CI execution is pending.
GUARD/NO-REPEAT: preserve unknown extension fields and avoid destructive normalization.
PRIORITY/MEMORY/RESOURCE: remain within Xray Config Forgery scope.
SELFTEST: test cases added; not locally executed.
DELIVERY: source and test commits recorded on the draft PR branch.
TRIPLE-REVIEW: reviewed nested-rule validation, operator validation, and balancer metadata handling at source level.
FINAL-AUDIT: not complete; requires passing CI and runtime/device/network verification.
