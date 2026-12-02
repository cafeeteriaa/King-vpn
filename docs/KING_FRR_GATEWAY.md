# KING VPN — FRRouting gateway integration

This module adds a real FRRouting configuration compiler for gateways operated
by the KING VPN owner. It supports BGP IPv4/IPv6, OSPFv2, OSPFv3, BFD toggles,
per-peer address-family selection, explicit import/export prefix lists, operator-selected network advertisements, OSPFv2 network statements and area ranges, passive-interface policy, default-route origination, OSPFv2/v3 interface timers, priority, network type and MTU controls, and advanced BGP peer controls including eBGP multihop, update-source, keepalive/hold timers, configurable maximum-prefix, graceful restart, next-hop-self, route-reflector-client, soft inbound refresh, community propagation and per-peer password authentication. OSPFv2 interfaces additionally support message-digest authentication with configurable key IDs.

It is a gateway-side tool. Android does not run FRRouting and must not report a
BGP/OSPF session as active merely because a configuration was generated.

## Requirements

- A Linux gateway whose routing configuration you administer.
- FRRouting installed and `vtysh` available on that gateway.
- The configured router IDs, ASNs, peer addresses, interfaces, areas and
  advertised prefixes must match your actual assigned topology.
- BGP peers must be configured on both ends. OSPF neighbors must share a
  compatible link, area, timers and authentication policy.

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
- OSPFv2 supports network-to-area matching, area range aggregation, passive-interface default/overrides and default-information origination. OSPFv2/v3 interface hello/dead/retransmit/transmit timers, priority and MTU controls are configurable per interface.
- BGP peer authentication is configured with the peer's `password` field. OSPFv2 interface message-digest authentication uses `authentication_key` and optional `authentication_key_id`. Use unique, strong secrets and provision matching values on both ends; the generated FRR config contains these secrets, so protect the input JSON and generated output as credentials. The compiler restricts accepted characters to avoid FRR command injection.
- BFD is enabled only on the peers/interfaces where the operator requests it.
  The peer must support compatible BFD settings. FRR's BFD daemon must also be
  enabled on the host.
- This is standards-based routing for gateways and prefixes the operator is
  authorized to administer. It does not implement unauthorized BGP/OSPF route
  hijacking, traffic interception, or route injection into networks outside
  the operator's control.
- The generator does not provision Linux interfaces, IP addresses, FRR
  packages, certificates, peer credentials, firewall rules, or remote gateway
  access. It also does not yet provide an authenticated Android-to-gateway
  control API. The operator must supply a valid peer topology and any required
  BGP/OSPF authentication settings.
- Live BGP adjacency, OSPF neighbor formation, RPKI validation, route
  convergence, BFD failover and end-to-end tunneled traffic must be verified
  on the actual gateway topology. Unit tests for the compiler are not proof of
  live routing.

## Automated tests

`test/test_king_frr_config.py` checks dual-stack BGP/OSPF output, BFD options,
default-route serialization, optional prefix filters, invalid inputs, and
duplicate peers. CI runs it through the repository's existing Python unittest
discovery step.


## Owner-authenticated remote management

For an optional mTLS-only management API with owner certificate fingerprint pinning, replay protection, FRR status collection, config validation/apply and an audit log, see [KING Gateway Agent](KING_GATEWAY_AGENT.md). The agent binds to loopback by default; remote binding is an explicit opt-in. It does not claim live adjacency or tunneled traffic without independent runtime evidence.
