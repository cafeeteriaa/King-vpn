# KING VPN Config Forgery — Session 045

## Scope
Continued the Xray Config Forgery work on the existing draft PR branch. No change was made to the repository's main branch, and no PR merge was performed.

## Implemented
- Added conservative validation for full-config Xray routing sections.
- Validates routing rule `type` when present (`field` or `logical`).
- Validates known string/list routing selectors: `inboundTag`, `domain`, `ip`, `source`, `protocol`, and `user`.
- Validates known string routing fields: `port`, `sourcePort`, `network`, `outboundTag`, `balancerTag`, and `attrs`.
- Validates logical nested-rule container shape and balancer collection shape.
- Preserves unknown/future routing extension fields; validation does not rewrite or discard them.
- Invalid routing data causes full-config composition to reject atomically, retaining the original routing section.

## Regression coverage added
- Rejects malformed rule type.
- Rejects non-string domain selector members.
- Rejects non-string outbound tag.
- Rejects malformed logical nested-rules container.
- Confirms valid routing selectors and unknown extension fields remain accepted and preserved.
- Confirms invalid composition leaves the original routing section unchanged.

## Commits
- Source: `8d6edf71787943cd380db15f4b78a3adb325b316`
- Tests: `5d534cb50002cba6d9138c46b37749234964c527`

## Verification status
- GitHub branch head observed after both commits: `5d534cb50002cba6d9138c46b37749234964c527`.
- CI run observed for source commit `8d6edf71787943cd380db15f4b78a3adb325b316`: pending at the time of this report. A passing result for the final test commit has not yet been established.
- Dart/Flutter tests have not been executed locally in this environment.
- Android device, TUN, live network, and DPI behavior remain unverified.
- This change is source-level validation; it does not prove that a traffic profile bypasses any particular filtering system.

## Audit labels
KING-OODA: inspect existing full-config composition before extending validation.
KIL/KILL: reject malformed routing data; do not silently coerce it.
LOOP/RCA: preserve original routing on invalid composition.
RECOVER/VERIFY: regression tests cover rejection and preservation; CI is pending.
GUARD/NO-REPEAT: preserve unknown extension fields and avoid destructive normalization.
PRIORITY/MEMORY/RESOURCE: stay within Xray Config Forgery scope and retain existing configuration data.
SELFTEST: test cases added; execution pending.
DELIVERY: source and test commits recorded on the draft PR branch.
TRIPLE-REVIEW: structural, preservation, and rollback paths reviewed at source level.
FINAL-AUDIT: not complete; requires passing CI and runtime/device/network verification.
