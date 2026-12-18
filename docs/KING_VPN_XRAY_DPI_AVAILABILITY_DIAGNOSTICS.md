# KING VPN — Xray DPI Availability Diagnostics

## Scope
This package makes the existing Xray DPI execution plan and adaptive-recovery telemetry report requested capabilities that are not actually connected to a compatible adapter. It does not add traffic obfuscation, service-identity spoofing, or claim new filtering-circumvention capability.

## Baseline and delivery
- Baseline commit: `5f6026c3c5b5b0e56c69d1237fe953ba5d7e1a95`
- Code/test head used to generate the patch: `e17214aedb9e5b803269ccbf65b6ab6eaef65a67`
- Development branch: `work/traffic-forgery-session020`
- PR: [#150](https://github.com/cafeeteriaa/King-vpn/pull/150) (open, Draft, not merged)
- Files changed: `lib/king_dpi_chain.dart`, `lib/king_unified_phase_adapters.dart`, `test/king_dpi_chain_test.dart`, `test/king_unified_phase_adapters_test.dart`.

## Implementation
1. `KingDpiStep.available` now distinguishes executable plan steps from requested-but-unavailable steps.
2. `KingDpiStep.unavailableReason` carries a safe, non-sensitive explanation for missing configuration, TLS, or optional strategy adapters.
3. `KingDpiPlan` retains requested segmentation, padding, and alternate-transport steps even when no compatible adapter is registered; unavailable steps are never executed.
4. `KingDpiRunResult.unavailableStrategyReasons` records why a strategy was missing or failed. Adapter exception details and adapter-provided failure strings are not copied into this diagnostic map.
5. The adaptive-recovery phase forwards the reason map in `dpi_unavailable_strategy_reasons`, alongside the existing strategy names, completion state, and independent bidirectional tunnel proof.

## Regression coverage added
- Plan-level assertions for unavailable optional strategy entries and TLS validation availability.
- Runtime assertions that missing optional adapters leave tunnel-health proof distinct from transformation completeness.
- Assertions that missing TLS validation is reported as unavailable instead of being implied as validated.
- Adapter-failure assertions that diagnostic reasons exist without echoing raw adapter failure text.
- Unified recovery-phase assertion that the reason map reaches phase evidence metadata.

## Verification status
- GitHub Actions for the code/test head `e17214a...` were not yet observed as completed when this report was prepared. Earlier intermediate runs were cancelled as newer commits arrived.
- The latest exact-head CI result must be checked before this package can be marked CI-verified.
- Local Dart/Flutter execution was not available through this GitHub-only editing session; the Dart tests are committed but are **not claimed as executed locally**.
- Android device/TUN, native Xray runtime, DNS/IP leak, real-network behavior, and CPU/RAM measurements remain **UNVERIFIED**.
- This package improves observability and truthful capability accounting; it does not fill the missing production adapters or establish end-to-end Xray completion.

## Audit
- Technical review: plan availability and runtime result reasons use the same strategy identifiers; configuration and TLS have explicit availability rules.
- Security/privacy review: the new reason map uses fixed generic messages and does not forward raw adapter exception/failure strings.
- Regression review: existing success/failure fields and tunnel verification requirements are preserved; new result fields have backward-compatible defaults.
- Final status: **PARTIAL / CI PENDING / Xray IN PROGRESS**. No later VPN core was started; `main` was not changed or merged.

## Artifacts
- Patch: [`KING_VPN_XRAY_DPI_AVAILABILITY.patch`](../KING_VPN_XRAY_DPI_AVAILABILITY.patch)
- SHA-256 manifest: [`SHA256SUMS_KING_VPN_XRAY_DPI_AVAILABILITY`](../SHA256SUMS_KING_VPN_XRAY_DPI_AVAILABILITY)
