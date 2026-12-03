# KING VPN — FRRouting gateway integration

This module adds a real FRRouting configuration compiler for gateways operated
by the KING VPN owner. It supports dual-stack BGP, OSPFv2, OSPFv3 and BFD;
BFD profiles (including multihop minimum-TTL), explicit single-/multi-hop peers; BGP strict BFD; OSPFv2 quick
BFD and per-interface detection intervals; OSPFv3 BFD profiles, NSSA/default origination, IPv6 area summarization,
SPF throttling, reference bandwidth, ECMP and scheduler write-multiplier;
BGP ECMP for eBGP/iBGP, AIGP-aware best-path selection, fast-convergence controls and per-AFI/SAFI ADD-PATH transmit/receive modes; per-peer address-family selection,
explicit import/export prefix lists, operator-selected network advertisements,
OSPFv2 network statements and area ranges, passive-interface policy,
default-route origination, OSPFv2/v3 interface timers, priority, network type
and MTU controls, and advanced BGP peer controls including eBGP multihop,
update-source, keepalive/hold timers, configurable maximum-prefix, graceful
restart, next-hop-self, route-reflector-client, soft inbound refresh, community
propagation, per-family route-map policy (local preference, MED, communities
and AS-path prepend), and RPKI/RTR cache integration with optional
invalid-origin rejection.

It is a gateway-side tool. Android does not run FRRouting and must not report a
BGP/OSPF session as active merely because a configuration was generated.
The owner-authenticated agent gathers BFD/BGP/OSPF JSON state and counters; BGP/OSPF adjacency evidence is independent of optional BFD, while peer-matched BFD health is reported separately;
runtime adjacency is marked verified only when all observed BFD sessions are
Up and at least one routing adjacency is Established/Full. The state parser
accepts FRR JSON field variants, including OSPFv2 `nbrState`, while requiring
successful command execution and parseable JSON. Optional active data-plane
evidence can be enabled with the agent's paired `--traffic-interface` and
`--traffic-probe-target` settings. The agent sends three ICMP probes bound
to the explicitly configured owner-managed tunnel interface and verifies
successful replies plus both transmit and receive byte-counter deltas. This
proves traffic traversed that interface during the probe; it does not by itself
prove application payload delivery or attribute every byte to BGP/OSPF.

The Smart Pilot retry guard applies only to repeated attempts for the same
Net Melli profile. A domestic/global profile transition is eligible immediately
so a prior attempt cannot hold the gateway on a stale routing policy.

## Requirements

- A Linux gateway whose routing configuration you administer.
- FRRouting installed and `vtysh` available on that gateway.
- The configured router IDs, ASNs, peer addresses, interfaces, areas and
  advertised prefixes must match your actual assigned topology.
- BGP peers must be configured on both ends. OSPF neighbors must share a
  compatible link, area and timers.

## Example topology

Save as `king-gateway.json`:

```json
{
  "hostname": "king-gateway",
  "router_id": "192.0.2.1",
  "bgp": {
    "local_as": 64512,
    "networks": ["10.20.0.0/16", "2001:db8:20::/48"],
    "neighbors": [
      {
        "address": "192.0.2.2",
        "remote_as": 64513,
        "families": ["ipv4", "ipv6"],
        "bfd": true,
        "ipv4_import_prefixes": ["10.0.0.0/8"],
        "ipv4_export_prefixes": ["10.20.0.0/16"],
        "ipv6_export_prefixes": ["2001:db8:20::/48"]
      }
    ]
  },
  "ospf": {
    "router_id": "192.0.2.1",
    "v2": {
      "interfaces": [
        {"name": "eth0", "area": "0.0.0.0", "bfd": true}
      ]
    },
    "v3": {
      "interfaces": [
        {"name": "eth1", "area": "0", "bfd": true}
      ]
    }
  }
}
```

The example uses documentation-only address ranges; replace them with the
actual addresses and prefixes assigned to your own gateway and peers.

## Generate and validate

```bash
python3 tools/king_frr_config.py king-gateway.json --output /tmp/king-frr.conf
```

The tool compiles the JSON, asks FRR to validate the candidate with
`vtysh -C -f`, and writes the generated configuration with restrictive file
permissions. It does not change the running daemon in this mode.

## Apply locally

```bash
sudo python3 tools/king_frr_config.py king-gateway.json \
  --output /tmp/king-frr.conf --apply
```

Apply mode requires root, an installed FRR `vtysh`, an existing integrated
`/etc/frr/frr.conf`, and a working `systemctl reload frr` service action.
It validates first, backs up the exact integrated config file under
`/var/backups/king-frr/`, then atomically replaces only the section between
`! KING VPN MANAGED ROUTING BEGIN` and
`! KING VPN MANAGED ROUTING END`. All content outside that marked region
(including static routes and other daemon configuration) is preserved. It
then requests an FRR reload and checks that the requested routing process
configuration appears in `show running-config`. If reload or verification
fails, the previous config file is atomically restored and another reload is
requested. This file-level rollback path still requires validation in an
isolated FRR lab before production use.

Before applying, enable the required daemons in `/etc/frr/daemons`:
`bgpd=yes` for BGP, `ospfd=yes` for OSPFv2, `ospf6d=yes` for OSPFv3,
and `bfdd=yes` when BFD is requested. The tool deliberately does not change
the host's daemon enablement or firewall policy.

## Operator controls and limitations

- No application-level prefix count is imposed unless the operator configures
  one in KING's route policy. FRR and the gateway's actual CPU/RAM capacity
  remain the real capacity boundary.
- Empty per-peer import/export prefix arrays do not create an application
  prefix-list. FRR's own eBGP policy defaults remain in effect; the tool does
  not globally disable those protections.
- Default-route origination is possible when the operator explicitly lists
  `0.0.0.0/0` or `::/0` in the topology. Verify the upstream contract and
  routing policy before applying it.
- BGP peer controls are independently configurable: multihop TTL, local update source, keepalive/hold timers, per-peer maximum-prefix, graceful restart, next-hop-self, iBGP route-reflector role, inbound soft reconfiguration and standard/extended/large community propagation.
- OSPFv2 supports network-to-area matching, area range aggregation, passive-interface default/overrides and default-information origination. It also supports FRR ABR behavior selection (cisco, ibm, shortcut, standard), shortcut-capable areas when abr_type=shortcut, and virtual links through an explicitly configured non-backbone, non-stub, non-NSSA transit area with independently validated hello/dead/retransmit/transmit-delay timers. OSPFv2/v3 interface hello/dead/retransmit/transmit timers, priority and MTU controls are configurable per interface. OSPFv2 additionally supports stub/NSSA area policy, NSSA default origination, per-area default cost, SPF throttle timers, reference bandwidth and ECMP path count. OSPFv3 supports NSSA areas with optional no-summary/default origination and metric controls, IPv6 intra-area and NSSA external route summarization/filtering, ASBR summary-address advertisement/filtering with tags and external metrics, aggregation timer, SPF throttle timers, reference bandwidth, up to 64 ECMP paths, write-multiplier tuning, administrative stub-router mode and adjacency-change logging. OSPFv2 supports NSSA Type-7 external route aggregation/filtering and suppress-forwarding-address policy.
- Per-peer IPv4/IPv6 import/export policy can set local preference, MED, standard communities and outbound AS-path prepend. FRR route-map semantics apply; confirm the intended policy with the upstream before applying.
- RPKI supports multiple TCP RTR caches with preference-based failover, polling/expiry/retry timers and optional rejection of RPKI-invalid routes. Install the FRR `frr-rpki-rtrlib` package and load the `rpki` module for `bgpd` (for example, `-M rpki` in `bgpd_options`) before enabling it. RPKI cache connectivity and ROA freshness must be monitored; an unavailable cache is not proof that a route is valid.
- BFD supports reusable profiles and per-peer overrides for control/echo
  intervals, detection multiplier, echo/demand/passive modes and session-change
  logging. It also supports authenticated key chains with cleartext, SHA-1 and
  HMAC-SHA-1 algorithms, profile/peer key-chain binding and meticulous SHA-1
  sequencing. Use SHA-1 or HMAC-SHA-1 rather than cleartext for routed links;
  key strings are emitted into the FRR config and therefore must be provisioned
  only through the owner-authenticated gateway channel and protected config
  storage (the compiler writes output with restrictive permissions). Echo receive interval can be explicitly disabled. Explicit peers
  support interface/VRF/multihop/local-address selection and minimum TTL.
  BGP peers support ordinary/strict BFD, strict hold-time, BFD profile binding
  and check-control-plane-failure; BGP BFD peers are materialized automatically
  with IPv4/IPv6 multihop source handling. OSPFv2 supports quick BFD and
  per-interface multiplier/minimum receive/transmit intervals; OSPFv3 supports
  named BFD profiles. BFD-monitored IPv4/IPv6 static routes are also supported,
  including multihop, source address, IPv6 source prefix and named profile.
  Enable `bfdd=yes` on the gateway and confirm compatible settings at both
  ends. Demand mode is available without forcing echo mode; when both ends use
  demand mode without echo, an independent path-verification mechanism is
  required or a failed path may not be detected.
- BGP ECMP supports separately configured eBGP and iBGP maximum paths up to
  the FRR CLI's documented 128-path ceiling, plus AS-path and peer-type
  multipath relaxation. The effective installed path count is still bounded
  by the FRR build, Linux kernel, and gateway forwarding resources.
- This is standards-based routing for gateways and prefixes the operator is
  authorized to administer. It does not implement unauthorized BGP/OSPF route
  hijacking, traffic interception, or route injection into networks outside
  the operator's control.
- The generator does not provision Linux interfaces, IP addresses, FRR
  packages, certificates, firewall rules, or remote gateway access. It also
  does not yet provide an authenticated Android-to-gateway control API. No
  additional KING application password or BGP/OSPF/BFD password is generated
  or imposed by this compiler.
- Live BGP adjacency, OSPF neighbor formation, RPKI cache connectivity and validation, route
  convergence, BFD failover and end-to-end tunneled traffic must be verified
  on the actual gateway topology. Unit tests for the compiler are not proof of
  live routing.

## Automated tests

`test/test_king_frr_config.py` checks dual-stack BGP/OSPF output, BFD options,
default-route serialization, optional prefix filters, invalid inputs, and
duplicate peers. CI runs it through the repository's existing Python unittest
discovery step.


## Owner-authenticated remote management

For an optional mTLS-only management API with owner certificate fingerprint pinning, replay protection, FRR status collection, config validation/apply and an audit log, see [KING Gateway Agent](KING_GATEWAY_AGENT.md). The agent binds to loopback by default; remote binding is an explicit opt-in. Live tunnel-interface evidence is opt-in and requires both `--traffic-interface` and `--traffic-probe-target`; without them the agent continues to report tunnel traffic as unverified. The target must be an operator-authorized unicast IP reachable through the selected tunnel interface.




### Password-free default

BGP peer password authentication and OSPFv2 message-digest authentication are optional and remain disabled unless an owner explicitly supplies each peer/interface secret. BFD authentication is also optional. Net Melli BGP/OSPF/BFD works without any password, key string, or key-chain when none is configured. No authentication secret is ever generated or prompted for by default.

## Named BFD peers

BFD peers accept an optional FRR label (label, 1–32 characters from
letters, digits, underscore, dot and hyphen). The compiler emits the label
inside the peer stanza, allowing FRR daemons and operators to refer to the
configured BFD session by its supported label where the relevant daemon
integration exposes that reference. Labels do not create authentication
secrets or alter the BFD packet security model.


## OSPFv2 LSA pacing and graceful transit withdrawal

The OSPFv2 compiler supports the FRR LSA pacing controls
(lsa_timers.throttle_all and lsa_timers.min_arrival, in milliseconds) and
max_metric_router_lsa. The latter accepts administrative mode or independent
on_startup (5–86400 seconds) and on_shutdown (5–100 seconds) windows. Startup
and shutdown max-metric modes allow the router to join or leave the topology
without immediately attracting transit traffic; they do not replace BFD or
prove forwarding continuity by themselves.


## BGP Graceful Restart and Long-Lived Graceful Restart

The BGP compiler accepts a `graceful_restart` object (or boolean shorthand)
with enabled, restart_time, stalepath_time, select_defer_time, rib_stale_time
and notification controls. It also supports the global
`long_lived_graceful_restart_stale_time` setting. Timer ranges are validated
against FRR's documented CLI ranges. Graceful Restart preserves eligible
forwarding state only when the forwarding plane and peer capabilities support
it; it is not a substitute for BFD or route/traffic verification.


## OSPFv3 Graceful Restart

OSPFv3 supports configurable restarting grace-period and helper operation,
including per-router-ID helper selection, strict LSA checking, supported grace
time and planned-only helper mode. These controls follow FRR's OSPFv3 Graceful
Restart CLI; successful recovery still depends on peer support and retained
forwarding state and must be validated on the live gateway.


OSPFv3 also accepts `lsa_min_arrival` in milliseconds (0–600000), emitted
as `timers lsa min-arrival`; this controls the minimum interval between
receiving newer instances of the same LSA.


## BGP forwarding continuity and convergence controls

The BGP compiler additionally supports `preserve_fw_state`,
`graceful_shutdown`, `advertisement_delay`, `input_queue_limit`, and
`output_queue_limit`. Advertisement delay holds outbound announcements while
local best-path/FIB convergence proceeds; graceful shutdown advertises the
standard graceful-shutdown community to drain traffic for planned maintenance.
Queue limits are configurable but should be sized against measured memory and
route-update rates. Preserve-forwarding-state is meaningful only when the
forwarding plane truly retains routes during the control-plane restart.


## KING Net Melli routing profile

The optional top-level `net_melli` object classifies BGP peers as domestic or
international and binds BFD to each classified peer. Example:

```json
{
  "net_melli": {
    "enabled": true,
    "active_profile": "domestic",
    "domestic_neighbors": ["192.0.2.2"],
    "international_neighbors": ["192.0.2.3"],
    "domestic_local_preference": 300,
    "international_local_preference": 100,
    "domestic_bfd_profile": "domestic-fast"
  }
}
```

Domestic and international peers receive independent IPv4/IPv6 import route
maps with local-preference values; classified peers have BFD enabled, with an
optional role-specific BFD profile. BGP BFD strict mode is independently
configurable per role using `domestic_bgp_bfd_strict` and
`international_bgp_bfd_strict`. Optional
`domestic_bgp_bfd_strict_hold_time` and
`international_bgp_bfd_strict_hold_time` values (0–65535 seconds) are emitted
only with the corresponding strict mode enabled. Strict mode prevents BGP
establishment until BFD is Up; use it only where this fail-closed behavior is
desired. When strict mode is selected, GR CBIT independence is not auto-enabled
for that peer because the strict failure policy takes precedence. Net Melli can also classify OSPF interfaces
using `domestic_ospf_interfaces` and `international_ospf_interfaces`.
The corresponding OSPFv2/v3 interfaces automatically enable BFD and inherit
their role's OSPF-specific BFD profile (or the role's general BFD profile).
For classified BGP peers, when BGP Graceful Restart is enabled globally or
for that peer, the compiler enables FRR's BFD
`check-control-plane-failure` behavior by default so a peer's advertised
control-plane restart can retain eligible stale routes. An explicit
`bfd_check_control_plane_failure: false` on a peer overrides that default;
strict BFD peers are not automatically switched to this GR-aware behavior.
They also receive role-specific OSPF interface costs: domestic defaults to 10
and international to 100 (lower OSPF cost is preferred). Set
`domestic_ospf_cost` and `international_ospf_cost` independently from 1 to
65535 to tune this policy. The same role costs are emitted for OSPFv2 and
OSPFv3; conflicting per-interface cost overrides are rejected rather than
silently defeating the Net Melli route policy. These costs operate within
normal OSPF route-selection rules and do not replace BGP local preference.
OSPFv2 quick re-adjacency is enabled by default for classified interfaces and
can be set per role with `domestic_ospf_bfd_quick` /
`international_ospf_bfd_quick`; OSPFv3 uses the FRR-supported BFD profile
syntax without an unsupported quick flag. The defaults prefer domestic paths (300)
over international paths (100), suitable for the domestic-only Net Melli
profile. Each role may bind a distinct BFD profile, including a separate
cryptographic key chain, so domestic and international peer authentication and
failure-detection timers can be managed independently. Set `active_profile` to `global` when international reachability is
healthy and configure the preference values for that operating policy. The
compiler does not infer reachability: KING's Net Melli selector must choose
`active_profile` using independent domestic and international probes over
mobile and Wi-Fi, validate actual routed traffic and apply hysteresis before
switching. This prevents a DNS-only or single-probe false positive from
changing the routing mode. The profile does not invent domestic prefixes or
routes; only prefixes learned from the configured BGP peers are eligible.

OSPFv3 interface BFD is supported with `bfd: true` and an optional
`bfd_profile`; FRR exposes this as `ipv6 ospf6 bfd [profile NAME]`. OSPFv2
uses `ip ospf bfd` and can additionally use the supported quick-restart and
interval controls. BFD sessions must be configured by bfdd and verified on the
live Gateway; a generated config alone is not proof of an Up session.


## Smart Pilot gateway profile bridge

The Android Smart Pilot controller now maps confirmed `domestic` and `global`
decisions to the corresponding `net_melli.active_profile` and calls the
existing owner-authenticated gateway API. The routing template is stored under
the Android platform secure-storage key
`king_net_melli_frr_config_v1`; owner mTLS material remains in the separate
`king_gateway_owner_v1.*` secure-storage entries. Provision a complete FRR
configuration through `KingNetMelliGatewayConfigStore.save(...)` after the
owner credentials have been saved. No gateway config or private key is written
to SharedPreferences, exported diagnostics, or logs.

This integration is opt-in by provisioning: absent credentials or config, the
Smart Pilot continues its ordinary VPN decision and does not attempt a gateway
change. A successful `/v1/config/apply` means FRR accepted and applied the
configuration; it does not mean BGP Established, OSPF Full, BFD Up, or actual
tunnel traffic has been verified. Use the gateway status endpoint and live
network tests for those separate acceptance checks.

For BFD authentication key chains, use FRR 10.7 or newer. The latest FRR BFD
reference documents SHA-1 and HMAC-SHA-1 key-chain authentication, meticulous
authentication, BGP BFD strict mode, OSPFv2 quick mode, and OSPFv3 BFD profile
binding. Multi-hop BFD does not support echo mode; configure a local address
for IPv6 multi-hop peers and set minimum TTL when the routed topology requires
a tighter receive-TTL check.
