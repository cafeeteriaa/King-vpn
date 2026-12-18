# KING VPN Config Forgery — Session 051
Date: 2026-12-15
Branch: `work/traffic-forgery-session020`
Baseline: `3cab3080863921c2dcd323d3cf68e8a3a1fdc6fa`
Source commits: `5cb93fc15aaaf225fbe57d74e96c28668cd21e98` (shared parser) and `3f93ec0cff670fa95d0504f1c708f6a6c9f1edb7` (strict cursor)
Test commit: `9fcde2dbe48376174870deab5469cd5cd53b5b29`

## Scope and implementation
Xray Config Forgery defensive input validation. Introduced one shared `_unsignedDecimal` parser and routed the following numeric grammars through it:
- endpoint port validation (positive 1..65535);
- Xray fragment packet selectors;
- CIDR prefix lengths;
- IP range pagination offset and limit deserialization, including the explicit resumable cursor field;
- fragmentation length and interval range validation, both early capability validation and the runtime application path.

Only ASCII decimal digits are accepted for serialized numeric strings. Existing integer values and ordinary decimal strings remain supported. Malformed signed, whitespace-padded, fractional or otherwise non-decimal forms are rejected rather than being accepted inconsistently by Dart's integer parser.

## Tests added
One positive case confirms valid decimal strings continue to apply for port, CIDR, pagination and fragmentation. Nine negative cases cover signed CIDR prefix, offset, limit, explicit cursor, fragment length, interval and packet selector, including whitespace-padded cursors. Existing Session 050 endpoint-port tests remain in place.

## Three reviews
- Technical: parsing is centralized, avoiding inconsistent use of `int.tryParse` at different validation stages.
- Security: rejects ambiguous/non-canonical numeric syntax before it reaches config generation.
- Regression: positive decimal-string compatibility and negative malformed-input status checks added. No existing feature or transport adapter was removed.

## Verification and blockers
- Changes committed and re-fetched from GitHub; source/test content and branch diff inspected.
- CI run 9748 (ID `49555324260`) for the earlier source commit was pending at last observation; final delivery-head CI still needs inspection.
- No local Dart/Flutter SDK execution in this environment. Therefore the new tests are committed but NOT locally executed.
- Android build, native Xray acceptance, device/TUN, live DNS/IP-leak and real-network behavior remain UNVERIFIED.

## Audit
Xray remains IN PROGRESS. No sing-box or subsequent core work was started. Main remains untouched. Next step: inspect final-head CI, then continue Xray runtime compatibility and recovery audits.
