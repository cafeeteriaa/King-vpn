# KING VPN — Test Report

Date: 2026-12-18
Repository: `cafeeteriaa/King-vpn`
Branch: `dev/xray-completion-20261218`
Recorded branch head: `a476d96b4975d8d7318d39efdd59386003bfe5b5`
Code under CI validation: `cf526402e5aec2ddefd072612535337cce53e`

## Passed on exact earlier commits

- Xray Plugin Import Regression #75/#76, #89/#90, #91/#92: passed on their respective exact commits.
- Coverage included 193 source guards, JVM process telemetry, shadow-run lifecycle, service wiring, Android source-copy closure, transport evidence, configuration structure, Xray source contracts, gomobile package checks, and import relocation.
- Xray Native Android Build #63 passed on `e6d720c7d7723af3cbc73532ed06bd21c00438e8`.

## Current-head checks

- Plugin Import Regression #102/#103: IN_PROGRESS; full Python suite included.
- Xray Native Android Build #64: IN_PROGRESS.
- King VPN Android CI #10022: IN_PROGRESS.

## Corrected historical failures

- Runs #95/#96: eight failures caused by compiling Android-only `KingAndroidProcReader` in a pure-JVM source glob. Fixed by excluding that Android-bound class from the JVM-only contract suite; Android build still includes it through `prepare_android.py`.
- Run #101: workflow YAML contained a duplicated `pull_request` key. Corrected in the recorded head.

## Not run / not verified

- Android device runtime: NEEDS_DEVICE_TEST.
- Real VPN/TUN ownership and release under device lifecycle stress: NEEDS_DEVICE_TEST.
- DNS/IP leak and real-network failover: NEEDS_NETWORK_TEST.
- Live throughput measurement through the production Xray tunnel: PENDING; no extra external test traffic was initiated.

A successful source/JVM test or AAR build is not evidence of live Android-device behavior.
