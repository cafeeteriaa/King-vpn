# KING Net Melli — 13 capability runtime

> **Readiness snapshot 2026-11-29:** این ۱۳ شناسه، capability داخلی Net Melli هستند و نباید به ۱۳ موتور یا سرویس VPN مستقل تبدیل شوند. چرخه و scheduler مشترک را Universal Engine مالک است. رجیستری Adapter فعلی ۱۱ descriptor دارد و فقط Xray integrated/selectable است؛ پنج پروتکل Hysteria 2، sing-box، Shadowsocks، WireGuard و AmneziaWG هنوز scaffold-only هستند. `ai_repair_optimization` به معنی عامل خودمختار فعال نیست؛ پروژهٔ مستقل KING AI جدا و فعلاً متوقف است. وضعیت CI و تست دستگاه باید از `CONTINUATION.md` و `FINAL_HANDOFF_FA.md` خوانده شود.

# KING Net Melli — 13 Internal Capabilities

This document is the canonical, version-controlled reference for the 13 internal
Net Melli subsystem capabilities discovered during the 11 architecture review rounds.
These are **not separate engines or external VPN protocol cores**. They describe the Net Melli diagnosis, discovery, scanning, compatibility, configuration, DPI, validation, recovery, learning, and resource capabilities; the Universal Engine owns their lifecycle generations and shared scheduling policy.

## Canonical capability list

| # | Capability ID | Capability name | Responsibility |
|---:|---|---|---|
| 1 | `connection_orchestrator` | Connection Orchestrator | Describes the ordered Net Melli pipeline; cancellation, continuation, and recovery generations are owned by `KingUniversalEngine`. |
| 2 | `network_intelligence` | Network Intelligence | Classifies domestic/global/unknown reachability from independent TLS, DNS, IPv4, and IPv6 evidence with confidence. |
| 3 | `discovery` | Discovery | Maintains source-attributed Iranian IP/ASN/BGP inventory and discovers DNS, domains, and endpoints. |
| 4 | `scanner` | Scanner | Coordinates DNS, domain, IPv4/IPv6 endpoint, TCP-port, SNI, ALPN, and future UDP/CDN scan adapters. |
| 5 | `compatibility` | Compatibility | Evaluates whether a transport/configuration and transformation are applicable to the detected network/operator and endpoint. |
| 6 | `real_traffic_validator` | Real Traffic Validator | Accepts success only from requests that traverse the active core/TUN; DNS, ping, TLS handshake, and structural config checks are not tunnel proof. |
| 7 | `config_intelligence` | Config Intelligence | Compiles and ranks valid configuration variants while preserving the original configuration as the baseline. |
| 8 | `network_identity` | Network Identity | Tracks physical network type, carrier/ISP and ASN identity without treating VPN interfaces as the physical network. |
| 9 | `dpi_traffic_transformation` | DPI & Traffic Transformation | Selects only transformations supported by the active runtime and records evidence; research-only packet forgery is never reported as implemented. |
| 10 | `capability_orchestrator` | Capability Orchestrator | Resolves capability availability, dependencies, compatibility, and fallback choices. |
| 11 | `multi_capability_connector` | Multi-Capability Connector | Connects internal diagnosis, discovery, DNS, IP, SNI/ALPN and validation adapters under the scanner's single-flight lease. It does not imply additional VPN cores are installed. |
| 12 | `ai_repair_optimization` | AI Repair & Optimization | Uses failure/success evidence to rank repairs and strategy variants; model-driven autonomous repair remains a separate capability until wired and tested. |
| 13 | `resource_health_manager` | Resource & Health Manager | Reports resource pressure and adapts batch sizes; the Universal Engine supplies the shared worker budget and owns cancellation/yield generations. |

## Execution order

1. The Universal Engine allocates a scoped scan generation; the Scanner capability obtains its single-flight lease through the Universal Engine scheduler.
2. Network Intelligence and Network Identity collect independent route and operator evidence.
3. Discovery refreshes source-attributed Iranian IPv4 and IPv6 prefix inventory, preserving last-known-good data on failure.
4. Scanner runs DNS, domain, IP/port, and SNI/ALPN phases serially with durable cursors.
5. Compatibility and Capability Orchestrator evaluate applicable transformations and supported configuration variants.
6. Config Intelligence compiles/ranks variants. DPI & Traffic Transformation may only claim runtime support when an actual adapter exists.
7. Multi-Capability Connector shares the lease and evidence between internal scanners and probes.
8. Real Traffic Validator confirms the selected route only after a real request through the active core/TUN.
9. AI Repair & Optimization uses verified outcomes; the Universal Engine enforces shared resource budgets, cancellation, continuation, and recovery.

## Evidence and status rules

- The network fingerprint is a SHA-256 digest used only to detect a physical-network change. It is not a carrier/ASN identifier. The operator token is collected separately by the interface/ASN detector, sanitized before diagnostics, and may remain unknown when the current network cannot reach public ASN sources.
- Operator network type is derived from the physical interface(s) owning the IPv4/IPv6 default route, not from every interface that is merely connected. Concurrent Wi-Fi and cellular default routes are labeled mixed; missing route evidence stays unknown rather than guessing.
- Adaptive configuration/compatibility learning is partitioned by access-network class and ASN as well as protocol, transport, security, port, and hashed host. Existing pre-partition learning remains a read-only fallback; new results are stored under the operator-aware key so historical evidence is not discarded.

- A phase completing means that phase's own work completed; it does not prove a VPN tunnel works.
- A full IP inventory pass is complete only when all configured cursor-backed IPv4 resources have been traversed. A yielded slice remains resumable and is not reported as complete.
- IPv6 prefixes are inventoried as prefixes. Broad IPv6 address spaces are not exhaustively enumerated; endpoint discovery and targeted validation are used.
- A configuration that parses or generates successfully is structurally validated, not traffic-validated.
- SNI/ALPN handshakes do not prove end-to-end tunnel traffic.
- The Real Traffic Validator only records success after a real request through the active core/TUN.
- Unsupported fake TCP/TLS/HTTP packet construction, raw packet injection, UDP forgery, and other research-only techniques remain explicitly unimplemented unless a safe, supported native adapter is implemented and tested.
- Resource controls bound concurrent work and memory per batch; they do not impose an artificial total-result ceiling. Discovery remains resumable and cursor-driven.

## Current implementation boundary

The capability-state aggregator is in `lib/king_national_scanner.dart` as
`KingNetMelliCapabilityRuntime`. It exposes all 13 capability states; generation and single-flight scheduling are owned by `KingUniversalEngine`. The runtime connects these states to
the current scanner phases, route evidence, operator identity, configuration
planning, resource budgets, and actual tunnel-traffic checks in `lib/main.dart`.

This registry and lifecycle integration is not a claim that every planned
sub-capability is complete. UDP discovery, comprehensive CDN/DPI adapters,
raw packet transformations, broad IPv6 enumeration, and full autonomous AI
repair require their own compatible implementations and evidence. Keep these
states partial/deferred until the implementation and tests exist.

## Tunnel validation evidence contract

- A successful request to one destination is recorded as connectivity probe evidence only.
- The validator becomes `completed` only after the stable-check path reports at least two successful destinations through the active core/TUN.
- The Connection capability cannot become `completed` from finishing the preflight scan; it waits for stable multi-destination tunnel proof.
- The Capability Connector additionally requires every durable scan phase, the complete IP inventory pass, restored phase-adapter edges, and stable tunnel proof. A successful individual adapter or a caller-provided aggregate boolean is insufficient.
- Failed stable checks and stable checks with fewer than two destinations remain non-complete.
- Diagnostics expose probe totals separately from stable pass/failure totals; route classification, DNS, SNI/ALPN, and config parsing cannot promote tunnel validation.

## Permanent acceptance criteria

- Preserve the 13 capability IDs and responsibilities above.
- Do not replace these internal capabilities with the external VPN core catalog.
- Keep one central scanner scheduler; do not create competing parallel scanners.
- Maintain durable cursor, deduplication, cancellation, and last-known-good inventory.
- Require end-to-end traffic evidence before marking a route/config healthy.
- Review architecture, security/resource behavior, and regression/tests independently.

## Runtime completion and adaptive resource contract (2026-11-28)

- Completing DNS, domain, IP, or SNI work in one invocation records phase-local evidence only. The Scanner capability remains partial/deferred until the complete required phase set has run and the durable IP inventory pass is complete.
- Discovery remains partial/deferred while any configured range cursor is pending. A non-empty prefix inventory is not equivalent to a completed traversal.
- recordResourceBudget is a diagnostics boundary, not a policy layer: it preserves the scheduler's positive worker, slice-duration, and port-batch values without applying secondary fixed ceilings. Resource policy is calculated by the adaptive scheduler from device capacity.
- Endpoint probe concurrency reuses natAdaptiveConcurrency; the prior independent 32-connection clamp has been removed.
- Address-wave sizing is derived from adaptive workers and the measured slice/port budget. The prior fixed 768-address wave ceiling has been removed; each wave still yields to cancellation and the durable range cursor.
- These changes remove duplicate hard ceilings, not resource safety. CPU-aware concurrency, bounded execution slices, cancellation, and resumable cursor traversal remain in force.
- Regression tests cover budgets above the former coordinator ceilings and prevent a single completed phase or non-empty inventory from falsely completing Discovery/Scanner.

## Dual-stack DNS evidence (2026-11-28)

- Resolver discovery now issues independent A (QTYPE 1) and AAAA (QTYPE 28) queries for each tested domain. Both use the same strict transaction-ID, QR/opcode, question, source-address/port, RCODE, answer-owner and CNAME-chain validation.
- A answers must be globally routable IPv4 addresses; AAAA answers must be globally routable IPv6 unicast addresses. Unspecified, loopback, link-local, unique-local, multicast, documentation and IPv4-mapped IPv6 ranges are rejected.
- DNS resolver scoring counts each domain once when either family returns a usable address, and reports IPv4 and IPv6 success counts separately. An IPv4-only resolver is therefore not falsely penalized for a domain without AAAA records.
- The per-resolver domain batch is reduced from eight to four because each domain now opens two concurrent family probes. This preserves approximately the former socket fan-out instead of doubling resource pressure.
- DNS success remains resolver evidence only; it is never promoted to proof of a working domestic/global data path or a validated VPN tunnel.
- Resolver transport itself now accepts both IPv4 and IPv6 literal addresses, binds the matching socket family, and verifies the response source by address bytes plus UDP/53 rather than string formatting. Global mode includes well-known public IPv6 resolver endpoints; national mode does not silently substitute those global resolvers for domestic ones. Manual DNS input accepts either address family.
- IPv6 DNS answers are accepted only from the global-unicast allocation 2000::/3; special-use protocol assignments, transition/translation, documentation and other non-global ranges are rejected. DNS name compression pointers must reference a prior in-packet offset; malformed forward or out-of-range pointers are rejected rather than being interpreted as truncated names.
- A yielded scan slice keeps discovery and scanner state `deferred` with its durable cursor, not `partial`; the distinction is covered by the coordinator regression test.


## Expanded route evidence matrix (2026-11-28)

- Smart Pilot now probes five independently administered domestic HTTPS targets and five global HTTPS targets instead of relying on a three-plus-three sample.
- Each route group requires a strict majority of its actual sample set (3/5 in production) before it is marked healthy. One or two successful endpoints remain degraded and cannot trigger a domestic/global route switch.
- A route group with zero successful TLS handshakes is only treated as unreachable after the full sample group has been attempted; incomplete/empty groups remain unknown.
- Confidence is normalized against the actual number of attempted endpoints, not a hard-coded six-probe ceiling. IPv6 remains a separate path hint and never upgrades TLS or tunnel validation.
- Configuration variant planning is accounted once per server; duplicate diagnostics accounting no longer doubles planned-variant/capability evidence.


## Independent diagnosis quorum and partial-evidence handling (2026-11-28)

- The lower-level NNIE diagnosis now applies the same strict-majority rule to its five domestic and five global TLS targets (3/5 in production), rather than treating one global TLS success as full global reachability.
- Raw per-route TLS successes and sample counts are retained in the evidence object. A minority of successful endpoints is represented as partial/unknown, not silently collapsed into an outage and not used to infer domestic-only reachability.
- DNS-poison suspicion is evaluated only when zero global TLS targets completed a handshake; partial global success cannot be mislabeled as a poisoned answer merely because it missed the majority quorum.
- DNS responses remain corroboration only and cannot upgrade a TLS route or VPN tunnel to healthy.


## SNI unresolved-target fairness and durable retry set (2026-11-28)

- A DNS-unresolved CDN target is stored as a SHA-256 identity in the scanner journal and retried on later slices; raw hostnames are not placed in the cursor.
- An unresolved target no longer breaks the scan loop or starves later targets. The scanner continues through other eligible endpoints while retaining the unresolved retry set.
- The SNI phase remains deferred until the unresolved set is empty. The journal validates and deduplicates every stored hash before persistence/recovery.

## Capability evidence accounting across resumable slices (2026-11-28)

- The capability catalog is classified once per scanner run; per-server configuration planning no longer inflates the resolved-capability counter.
- UDP and CDN adapter counters are restored cumulative journal snapshots. They replace the current run's snapshot instead of being added again on every resumed slice.
- Transformation, repair, and compatibility counters remain event-based because each records a distinct execution/evaluation rather than a restored aggregate snapshot.


## Decisive route classification versus reachability ratio (2026-11-28)

- Network Intelligence now tracks a verified route class separately from the successful-TLS ratio. A fully sampled domestic-only, global-only, dual-stack, or offline classification can complete its classification capability even when the unavailable route contributes zero successful handshakes.
- Partial/degraded groups and incomplete sample sets remain unverified. This does not upgrade DNS, IPv6 hints, TLS probes, or config checks into proof of VPN tunnel traffic.


## Network identity fingerprint validation hardening (2026-11-28)

- SHA-256 network fingerprints are accepted only when the entire normalized value is exactly 64 hexadecimal characters; valid uppercase hex is normalized to lowercase.
- Prefix-valid values with trailing data, leading data, invalid hex, or incorrect lengths remain unavailable and cannot enter route-identity diagnostics.
- Regression coverage exercises valid uppercase input and malformed-length, prefix/suffix, and non-hex cases.


## Stale asynchronous evidence isolation (2026-11-28)

- Every coordinator run advances a monotonic run generation exposed as `runToken`.
- Tunnel validation and repair-evaluation callbacks may carry the generation captured before their asynchronous network requests. If a newer scan/run starts before the callback returns, the coordinator rejects that stale result without changing traffic counters, promoting the Connection Orchestrator, or validating a repair strategy.
- The active connection verifier captures one token before its delay and network probes, passes that same token to both preliminary and stable validation, and treats a rejected stale result as a failed verification result for that invocation.
- This is intentionally fail-closed: a delayed response from a previous carrier, route, or connection attempt cannot be reused as evidence for the current run.
- Callers that do not cross an asynchronous boundary may omit the token for compatibility; asynchronous tunnel-validation paths must always pass the captured token.
- Regression tests cover a run transition between request start and response completion, including the one-shot repair association.


## Stale asynchronous adapter evidence isolation (2026-11-28)

- The monotonic run generation now guards UDP discovery snapshots, CDN validation snapshots, compatibility evaluation, and adapter-invocation evidence in addition to tunnel and repair proof.
- The active scanner captures its generation immediately after starting a run and passes it through each asynchronous phase callback. Results from a prior scan are discarded before counters, adapter state, or capability state can be mutated.
- Callers that are synchronous and not tied to a scan generation may omit the optional token; asynchronous scanner callbacks must supply it.
- Regression coverage starts a newer run, submits stale UDP/CDN/compatibility/adapter callbacks, and verifies that the new run's counters and capability states remain untouched.


- The same generation guard now covers phase start/completion, configuration-plan accounting, and end-of-run aggregation. A late-finishing scan cannot complete, defer, or otherwise overwrite the state of a newer run.


## Scanner generation ownership and journal commit fencing (2026-11-28)

- The public scan-flight wrapper captures the generation created by its preflight invocation. It updates the last report, schedules a continuation, and finalizes scan phase only while that generation remains current.
- Status callbacks and journal checkpoints are rejected once the scan generation is superseded.
- Journal commits re-check the generation inside the serialized append queue immediately before writing, preventing a queued old cursor from being appended after a newer run starts.
- Regression coverage verifies a checkpoint invalidated while queued is not appended and does not advance the durable sequence.


- Every direct phase transition in the asynchronous preflight body, including early cancellation and exception exits, uses the same generation ownership check. A stale completion path cannot overwrite the visible phase even when it exits before the normal finalizer.

- Scan-flight coalescing is generation-aware. New callers join an active scan only while it owns the current capability generation; after supersession they wait for the stale flight to unwind and then start/join the replacement. This prevents a cancelled old future from being returned as if it represented the current scan.


### Generation fencing for network identity and inventory evidence

- Network fingerprint/operator identity, domestic/global IPv4/IPv6 route evidence, prefix inventory counts, and adaptive resource-budget snapshots are accepted only from the active scan generation.
- The scanner passes its captured run token to each asynchronous evidence recorder. A late diagnosis or inventory callback from a superseded run is ignored rather than overwriting the new run's current evidence.
- Regression coverage exercises all four recorders after a newer generation has started.


- Journal phase restoration is generation-fenced as well. A delayed journal open/read from an older preflight cannot repopulate the new run's completed-phase set.


## UDP DNS slice completion fence (2026-11-28)

- DNS resolver inventory probes use real UDP A/AAAA datagrams, but their phase must not be checkpointed complete when cancellation or the slice deadline interrupts the inventory.
- The scanner now records a deferred DNS checkpoint on interruption and advances to domain discovery only after the UDP inventory has completed within the active generation and slice.
- The source-guard suite asserts the completion fence and the durable incomplete checkpoint.


## Independent UDP DNS route inventory expansion (2026-11-28)

- UDP DNS inventory now probes five independently administered domestic domains and five global domains, each with separate A and AAAA queries, across the currently discovered resolver inventory.
- Domestic and global target groups remain separately tagged in the job plan so future route-corroboration work cannot accidentally collapse them into one undifferentiated list.
- Every query remains cancellable and uses the existing strict DNS wire-response validation. UDP DNS answers are resolver evidence only; they do not establish route classification or working VPN tunnel traffic.
- The inventory remains bounded by the active adaptive worker count and scanner slice. A deadline or network-generation change retains the incomplete DNS checkpoint for a later slice.

- UDP DNS inventory now persists a contiguous completed-job cursor and a SHA-256 fingerprint of the normalized resolver/domain/query-type inventory. Parallel workers may finish out of order, but the cursor advances only across a contiguous prefix of completed (non-cancelled) probes; a changed resolver inventory resets the cursor instead of skipping or replaying mismatched jobs.
- Per-slice UDP counters are restored and accumulated across resumptions, with domestic/global target responses retained separately for diagnostics. These counts remain DNS resolver evidence only.
