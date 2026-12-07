# KING VPN — Master Progress (Session 014)

## Fixed order
Xray → sing-box → AmneziaWG → nthLink/Leaf → Hysteria 2 → WireGuard → Shadowsocks.

Each core has seven packages; total 49. No next core starts until all seven packages of the current core are complete.

## Current summary
- Source checkpoint: Session 013 ZIP, SHA-256 `8d1c9483c4cf0c00c5d2ebe53a081f5c157584e1cd1fa6811c575973b374d447`.
- Session 014 made a narrow Xray adapter testability improvement.
- Xray: IN PROGRESS.
- sing-box through Shadowsocks: NOT STARTED.
- Completed core lines: 0 of 7.
- Completed packages: 0 of 49.

## Xray package matrix
| Package | Scope | Status | Evidence / blocker |
|---|---|---|---|
| 1 | Core & Runtime | IN PROGRESS | Adapter/lifecycle JVM harnesses; native AAR and Android build/runtime not verified. |
| 2 | Engines & Adapters | IN PROGRESS | Session 013 launch-failure fix retained; Session 014 removed mutable static test seam. Native runtime not verified. |
| 3 | Protocols & Capabilities | IN PROGRESS | Session 40 NAT/DPI pipeline wiring reported and source present; Dart integration tests not run here. |
| 4 | Management, Resources & Recovery | IN PROGRESS | JVM lifecycle/backoff/deadline evidence; Dart last-known-good runtime path not executed. |
| 5 | Testing & Bug Fixing | IN PROGRESS | Focused tests pass; full suite interrupted at 60 seconds; device tests unavailable. |
| 6 | Three Reviews | IN PROGRESS | Three focused review passes documented for Session 014 delta; full-scope reviews remain open. |
| 7 | Final Audit & Delivery | IN PROGRESS | Session 014 partial audit and artifacts; Xray acceptance criteria remain open. |

## Cores 2–7
All 42 packages for sing-box, AmneziaWG, nthLink/Leaf, Hysteria 2, WireGuard and Shadowsocks remain NOT STARTED.

## Next actions
1. Obtain Android SDK/NDK, Gradle, gomobile and Flutter/Dart-capable build environment.
2. Run Dart configuration integration and exact JSON forwarding checks.
3. Build and verify native Xray AAR and Android integration.
4. Continue Xray package 5, full-scope triple review, and final audit.
5. Start sing-box only after all seven Xray packages are complete.
