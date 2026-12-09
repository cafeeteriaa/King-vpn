# KING VPN Traffic Transformation — Session 026

Date: 2026-12-08
Branch: main
Scope: Correct active Xray transport-validation call path

## Critical audit finding
The source contains two same-named `_validFullTransportSettings` implementations. The full-config outbound validator calls the later implementation, not the earlier helper. Earlier Session024/025 edits had updated only the first copy and therefore did not establish the claimed validation on the active full-config path.

## Corrective change
Updated the later, active `_validFullTransportSettings` implementation used by `_validFullOutbound`:
- TCP HTTP request/response template validation: selector, scalar values, absolute paths, header names and header value lists.
- KCP seed and header selector safety checks.
- QUIC security/key and header selector safety checks.
- Domain-socket path control-character validation.
- HTTPUpgrade/XHTTP/SplitHTTP host, path, mode and header validation.
- Existing unknown JSON extension keys remain round-tripped and preserved; invalid full-config composition remains atomic.

## Commit
- Active engine validator: `f21da581fdbdca82b4e14f8b38b7f459edc3d82a`

## Existing regression coverage
The repository test file already contains tests for:
- TCP HTTP request/response header templates and atomic rejection.
- KCP seed and QUIC security/header tokens, including extension preservation.

These tests now exercise the active full-config path through the public profile transformation API.

## Verification
- GitHub read-back of engine: pending.
- Dart/Flutter test execution: NOT RUN.
- CI: no run was returned for the engine-only commit at report creation.
- Android/device/TUN/packet capture/live-network/DPI: NOT RUN.
- Filtering-bypass equivalence: NOT VERIFIED.

## Status
CORRECTIVE PARTIAL — The active call path now contains the transport checks that prior reports had attributed to the engine. Previous Session024/025 claims must be interpreted with this correction. The 190-component engine is NOT COMPLETE.
