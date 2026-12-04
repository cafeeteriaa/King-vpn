import importlib.util
import os
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('king_frr_config', 'tools/king_frr_config.py')
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class KingFrrConfigTests(unittest.TestCase):
    def test_dual_stack_bgp_ospf_and_bfd(self):
        config = MODULE.compile_frr_config({
            'hostname': 'king-gw',
            'router_id': '192.0.2.1',
            'bgp': {
                'local_as': 64512,
                'networks': ['10.10.0.0/16', '2001:db8:10::/48'],
                'neighbors': [{
                    'address': '192.0.2.2', 'remote_as': 64513,
                    'families': ['ipv4', 'ipv6'], 'bfd': True,
                    'ipv4_import_prefixes': ['10.0.0.0/8'],
                    'ipv4_export_prefixes': ['10.10.0.0/16'],
                    'ipv6_export_prefixes': ['2001:db8:10::/48'],
                }],
            },
            'ospf': {
                'v2': {'interfaces': [{'name': 'eth0', 'area': '0.0.0.0', 'bfd': True}]},
                'v3': {'interfaces': [{'name': 'eth1', 'area': '0', 'bfd': True}]},
            },
        })
        self.assertIn('router bgp 64512', config)
        self.assertIn('network 10.10.0.0/16', config)
        self.assertIn('network 2001:db8:10::/48', config)
        self.assertIn('neighbor 192.0.2.2 bfd', config)
        self.assertIn('peer 192.0.2.2', config)
        self.assertIn('no shutdown', config)
        self.assertIn('ip ospf bfd', config)
        self.assertIn('ipv6 ospf6 bfd', config)
        self.assertIn('route-map KING-IPV4-IN-RM-192_0_2_2', config)
        self.assertIn(MODULE.MANAGED_BEGIN, config)
        self.assertIn(MODULE.MANAGED_END, config)
        self.assertLess(config.index('router ospf'), config.index('interface eth0'))
        self.assertLess(config.index('router ospf6'), config.index('interface eth1'))
        self.assertLess(config.index('ip prefix-list'), config.index('router bgp'))

    def test_ospfv2_network_area_range_and_passive_policy_are_compiled(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'ospf': {'v2': {
                'passive_interface_default': True,
                'networks': [{'prefix': '10.20.0.0/16', 'area': '0.0.0.1'}],
                'area_ranges': [{'prefix': '10.20.0.0/16', 'area': '0.0.0.1'}],
                'default_information_originate': True,
                'interfaces': [
                    {'name': 'eth0', 'area': '0.0.0.1', 'passive': True},
                    {'name': 'eth1', 'area': '0.0.0.1', 'passive': False,
                     'hello_interval': 5, 'dead_interval': 20, 'priority': 100,
                     'network_type': 'point-to-point', 'mtu_ignore': True},
                ],
            }},
        })
        for expected in (
            'passive-interface default',
            'no passive-interface eth1',
            'network 10.20.0.0/16 area 0.0.0.1',
            'area 0.0.0.1 range 10.20.0.0/16',
            'default-information originate',
            'ip ospf hello-interval 5',
            'ip ospf dead-interval 20',
            'ip ospf priority 100',
            'ip ospf network point-to-point',
            'ip ospf mtu-ignore',
        ):
            self.assertIn(expected, config)
        self.assertNotIn('ip ospf passive', config)

    def test_ospfv2_virtual_links_and_shortcut_abr_are_compiled(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'ospf': {'v2': {
                'abr_type': 'shortcut',
                'shortcut_areas': ['0.0.0.2'],
                'virtual_links': [{
                    'transit_area': '0.0.0.2',
                    'router_id': '192.0.2.9',
                    'hello_interval': 5,
                    'dead_interval': 20,
                    'retransmit_interval': 8,
                    'transmit_delay': 2,
                }],
            }},
        })
        for expected in (
            'ospf abr-type shortcut',
            'area 0.0.0.2 shortcut',
            'area 0.0.0.2 virtual-link 192.0.2.9',
            '  hello-interval 5',
            '  dead-interval 20',
            '  retransmit-interval 8',
            '  transmit-delay 2',
        ):
            self.assertIn(expected, config)

    def test_ospfv2_virtual_links_reject_invalid_transit_and_timers(self):
        invalid = [
            {'virtual_links': [{'transit_area': '0', 'router_id': '192.0.2.9'}]},
            {'virtual_links': [{'transit_area': '0.0.0.2', 'router_id': '192.0.2.1'}]},
            {'virtual_links': [{'transit_area': '0.0.0.2', 'router_id': '192.0.2.9',
                                'hello_interval': 20, 'dead_interval': 20}]},
            {'virtual_links': [{'transit_area': '0.0.0.2', 'router_id': '192.0.2.9',
                                'hello_interval': True}]},
            {'virtual_links': [{'transit_area': '0.0.0.2', 'router_id': '192.0.2.9'},
                               {'transit_area': '0.0.0.2', 'router_id': '192.0.2.9'}]},
            {'abr_type': 'invalid'},
            {'abr_type': []},
            {'abr_type': {}},
            {'shortcut_areas': ['0.0.0.2']},
            {'abr_type': 'shortcut', 'areas': [{'id': '0.0.0.2', 'type': 'nssa'}],
             'shortcut_areas': ['0.0.0.2']},
        ]
        for options in invalid:
            with self.subTest(options=options), self.assertRaises(MODULE.ConfigError):
                MODULE.compile_frr_config({
                    'router_id': '192.0.2.1', 'ospf': {'v2': options},
                })

    def test_ospfv3_interface_timers_and_priority_are_compiled(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'ospf': {'v3': {'interfaces': [{
                'name': 'eth0', 'area': '0', 'hello_interval': 3,
                'dead_interval': 12, 'priority': 90, 'mtu_ignore': True,
            }]}},
        })
        self.assertIn('ipv6 ospf6 hello-interval 3', config)
        self.assertIn('ipv6 ospf6 dead-interval 12', config)
        self.assertIn('ipv6 ospf6 priority 90', config)
        self.assertIn('ipv6 ospf6 mtu-ignore', config)

    def test_ospf_rejects_invalid_timers_and_prefix_versions(self):
        invalid = [
            {'ospf': {'v2': {'interfaces': [{'name': 'eth0', 'hello_interval': 0}]}}},
            {'ospf': {'v2': {'networks': [{'prefix': '2001:db8::/32'}]}}},
            {'ospf': {'v2': {'area_ranges': [{'prefix': '10.0.0.0/8'}]}}},
            {'ospf': {'v2': {'passive_interface_default': 'yes'}}},
            {'ospf': {'v2': {'interfaces': [{'name': 'eth0', 'passive': 'yes'}]}}},
            {'ospf': {'v2': {'interfaces': [{'name': 'eth0', 'mtu_ignore': 1}]}}},
            {'ospf': {'v2': {'interfaces': [{'name': 'eth0', 'network_type': []}]}}},
            {'ospf': {'v3': {'interfaces': [{'name': 'eth0', 'bfd': 'yes'}]}}},

        ]
        for options in invalid:
            document = {'router_id': '192.0.2.1', **options}
            with self.subTest(options=options), self.assertRaises(MODULE.ConfigError):
                MODULE.compile_frr_config(document)

    def test_default_route_can_be_compiled_when_operator_lists_it(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'bgp': {'local_as': 64512, 'networks': ['0.0.0.0/0']},
        })
        self.assertIn('network 0.0.0.0/0', config)

    def test_empty_peer_filters_do_not_create_implicit_app_filter(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'bgp': {'local_as': 64512, 'neighbors': [
                {'address': '192.0.2.2', 'remote_as': 64513},
            ]},
        })
        self.assertIn('neighbor 192.0.2.2 remote-as 64513', config)
        self.assertNotIn('prefix-list', config)

    def test_rejects_invalid_asn_prefix_router_id_and_interface(self):
        invalid = [
            {'router_id': '192.0.2.1', 'bgp': {'local_as': 0}},
            {'router_id': '192.0.2.1', 'bgp': {'local_as': 64512, 'networks': ['10.0.0.1/24']}},
            {'router_id': 'not-an-ip', 'bgp': {'local_as': 64512}},
            {'router_id': '192.0.2.1', 'ospf': {'v2': {'interfaces': [{'name': 'bad interface'}]}}},
        ]
        for document in invalid:
            with self.subTest(document=document):
                with self.assertRaises(MODULE.ConfigError):
                    MODULE.compile_frr_config(document)

    def test_bgp_peer_operational_controls_are_compiled(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'bgp': {'local_as': 64512, 'neighbors': [{
                'address': '198.51.100.2', 'remote_as': 64513,
                'families': ['ipv4', 'ipv6'], 'bfd': True,
                'ebgp_multihop': 4, 'update_source': 'lo',
                'timers': {'keepalive': 20, 'holdtime': 60},
                'maximum_prefix': 250000,
                'graceful_restart': True, 'next_hop_self': True,
                'soft_reconfiguration_inbound': True,
                'send_community': 'both',
            }]},
        })
        for expected in (
            'neighbor 198.51.100.2 ebgp-multihop 4',
            'neighbor 198.51.100.2 update-source lo',
            'neighbor 198.51.100.2 timers 20 60',
            'neighbor 198.51.100.2 maximum-prefix 250000',
            'neighbor 198.51.100.2 graceful-restart',
            'neighbor 198.51.100.2 next-hop-self',
            'neighbor 198.51.100.2 soft-reconfiguration inbound',
            'neighbor 198.51.100.2 send-community both',
        ):
            self.assertIn(expected, config)

    def test_bgp_peer_operational_controls_reject_invalid_values(self):
        base = {'router_id': '192.0.2.1', 'bgp': {'local_as': 64512, 'neighbors': [
            {'address': '198.51.100.2', 'remote_as': 64513},
        ]}}
        invalid_peers = [
            {'ebgp_multihop': 0},
            {'ebgp_multihop': 256},
            {'update_source': 'bad interface'},
            {'timers': {'keepalive': 60, 'holdtime': 60}},
            {'timers': {'keepalive': 0, 'holdtime': 60}},
            {'maximum_prefix': -1},
            {'send_community': 'unknown'},
            {'send_community': ['standard']},
            {'graceful_restart': 'yes'},
        ]
        for options in invalid_peers:
            document = {'router_id': base['router_id'], 'bgp': {
                'local_as': 64512, 'neighbors': [{**base['bgp']['neighbors'][0], **options}],
            }}
            with self.subTest(options=options), self.assertRaises(MODULE.ConfigError):
                MODULE.compile_frr_config(document)

    def test_bgp_advanced_peer_security_and_route_server_controls(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'bgp': {'local_as': 64512, 'neighbors': [{
                'address': '198.51.100.2', 'remote_as': 64513,
                'ttl_security_hops': 2, 'allowas_in': 3,
                'default_originate': True, 'as_override': True,
                'remove_private_as': True, 'route_server_client': True,
            }]},
        })
        for expected in (
            'neighbor 198.51.100.2 ttl-security hops 2',
            'neighbor 198.51.100.2 allowas-in 3',
            'neighbor 198.51.100.2 default-originate',
            'neighbor 198.51.100.2 as-override',
            'neighbor 198.51.100.2 remove-private-AS',
            'neighbor 198.51.100.2 route-server-client',
        ):
            self.assertIn(expected, config)

    def test_bgp_advanced_peer_controls_reject_invalid_values(self):
        invalid = [
            {'ttl_security_hops': 0},
            {'ttl_security_hops': 255},
            {'ttl_security_hops': True},
            {'allowas_in': 0},
            {'allowas_in': 11},
            {'allowas_in': True},
            {'default_originate': 'yes'},
            {'as_override': 1},
            {'remove_private_as': 'true'},
            {'route_server_client': True, 'remote_as': 64512},
        ]
        for options in invalid:
            remote_as = options.pop('remote_as', 64513)
            with self.subTest(options=options), self.assertRaises(MODULE.ConfigError):
                MODULE.compile_frr_config({
                    'router_id': '192.0.2.1',
                    'bgp': {'local_as': 64512, 'neighbors': [{
                        'address': '198.51.100.2', 'remote_as': remote_as, **options,
                    }]},
                })

    def test_route_reflector_client_is_restricted_to_ibgp(self):
        document = {'router_id': '192.0.2.1', 'bgp': {'local_as': 64512, 'neighbors': [
            {'address': '198.51.100.2', 'remote_as': 64513, 'route_reflector_client': True},
        ]}}
        with self.assertRaises(MODULE.ConfigError):
            MODULE.compile_frr_config(document)

    def test_rejects_duplicate_neighbors_and_family_mismatched_filters(self):
        duplicate = {'router_id': '192.0.2.1', 'bgp': {'local_as': 64512, 'neighbors': [
            {'address': '192.0.2.2', 'remote_as': 64513},
            {'address': '192.0.2.2', 'remote_as': 64514},
        ]}}
        mismatch = {'router_id': '192.0.2.1', 'bgp': {'local_as': 64512, 'neighbors': [
            {'address': '192.0.2.2', 'remote_as': 64513, 'families': ['ipv6'],
             'ipv6_export_prefixes': ['10.0.0.0/8']},
        ]}}
        for document in (duplicate, mismatch):
            with self.subTest(document=document):
                with self.assertRaises(MODULE.ConfigError):
                    MODULE.compile_frr_config(document)

    def test_managed_region_preserves_unrelated_gateway_configuration(self):
        existing = (
            'hostname edge-gateway\n'
            'service integrated-vtysh-config\n'
            'router static\n'
            ' ip route 203.0.113.0/24 Null0\n'
        )
        generated = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'bgp': {'local_as': 64512, 'networks': ['10.0.0.0/8']},
        })
        merged = MODULE.merge_managed_region(existing, generated)
        self.assertIn('hostname edge-gateway', merged)
        self.assertIn('ip route 203.0.113.0/24 Null0', merged)
        self.assertIn('router bgp 64512', merged)
        self.assertEqual(merged.count(MODULE.MANAGED_BEGIN), 1)
        updated = MODULE.merge_managed_region(merged, generated.replace('10.0.0.0/8', '10.1.0.0/16'))
        self.assertIn('10.1.0.0/16', updated)
        self.assertNotIn('10.0.0.0/8', updated)
        self.assertEqual(updated.count(MODULE.MANAGED_BEGIN), 1)

    def test_managed_region_rejects_malformed_markers(self):
        with self.assertRaises(MODULE.ConfigError):
            MODULE.merge_managed_region(
                MODULE.MANAGED_BEGIN + '\n',
                MODULE.compile_frr_config({
                    'router_id': '192.0.2.1',
                    'bgp': {'local_as': 64512},
                }),
            )
    def test_bgp_rpki_cache_and_invalid_origin_rejection(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'bgp': {
                'local_as': 64512,
                'rpki': {
                    'caches': [
                        {'host': 'rtr1.example.net', 'port': 3323, 'preference': 1},
                        {'host': '192.0.2.20', 'port': 3323, 'preference': 2},
                    ],
                    'polling_period': 120,
                    'expire_interval': 3600,
                    'retry_interval': 30,
                    'reject_invalid': True,
                },
                'neighbors': [{
                    'address': '192.0.2.2', 'remote_as': 64513,
                    'families': ['ipv4', 'ipv6'],
                }],
            },
        })
        for expected in (
            'rpki',
            'rpki cache tcp rtr1.example.net 3323 preference 1',
            'rpki cache tcp 192.0.2.20 3323 preference 2',
            'rpki polling_period 120',
            'rpki expire_interval 3600',
            'rpki retry_interval 30',
            'route-map KING-IPV4-IN-RM-192_0_2_2 deny 5',
            'match rpki invalid',
            'neighbor 192.0.2.2 route-map KING-IPV4-IN-RM-192_0_2_2 in',
            'neighbor 192.0.2.2 route-map KING-IPV6-IN-RM-192_0_2_2 in',
        ):
            self.assertIn(expected, config)

    def test_bgp_route_policy_attributes_compile_for_each_family_and_direction(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'bgp': {'local_as': 64512, 'neighbors': [{
                'address': '192.0.2.2', 'remote_as': 64513,
                'families': ['ipv4', 'ipv6'],
                'ipv4_import_policy': {
                    'local_preference': 250, 'communities': ['64512:100', 'no-export'],
                    'community_additive': True,
                },
                'ipv4_export_policy': {'med': 75, 'as_path_prepend': [64512, 64512]},
                'ipv6_import_policy': {'local_preference': 180},
                'ipv6_export_policy': {'med': 120},
            }]},
        })
        for expected in (
            'set local-preference 250',
            'set community 64512:100 no-export additive',
            'set metric 75',
            'set as-path prepend 64512 64512',
            'set local-preference 180',
            'set metric 120',
            'neighbor 192.0.2.2 route-map KING-IPV4-IN-RM-192_0_2_2 in',
            'neighbor 192.0.2.2 route-map KING-IPV4-OUT-RM-192_0_2_2 out',
            'neighbor 192.0.2.2 route-map KING-IPV6-IN-RM-192_0_2_2 in',
            'neighbor 192.0.2.2 route-map KING-IPV6-OUT-RM-192_0_2_2 out',
        ):
            self.assertIn(expected, config)

    def test_rpki_and_route_policy_reject_invalid_configuration(self):
        invalid = [
            {'rpki': {'reject_invalid': True}},
            {'rpki': {'caches': [{'host': 'bad host', 'port': 3323}]}},
            {'rpki': {'caches': [{'host': 'rtr.example', 'port': 0}]}},
            {'rpki': {'polling_period': 0}},
            {'rpki': {'caches': [], 'unexpected': True}},
        ]
        for options in invalid:
            with self.subTest(options=options), self.assertRaises(MODULE.ConfigError):
                MODULE.compile_frr_config({
                    'router_id': '192.0.2.1',
                    'bgp': {'local_as': 64512, **options},
                })
        bad_policy = {'router_id': '192.0.2.1', 'bgp': {'local_as': 64512, 'neighbors': [{
            'address': '192.0.2.2', 'remote_as': 64513,
            'ipv4_import_policy': {'local_preference': -1},
        }]}}
        with self.assertRaises(MODULE.ConfigError):
            MODULE.compile_frr_config(bad_policy)

    def test_ospfv2_area_types_spf_throttling_and_ecmp(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'ospf': {'v2': {
                'areas': [
                    {'id': '0.0.0.10', 'type': 'stub', 'no_summary': True, 'default_cost': 25},
                    {'id': '0.0.0.20', 'type': 'nssa', 'default_information_originate': True},
                ],
                'spf_timers': {
                    'initial_delay': 100, 'initial_holdtime': 300, 'maximum_holdtime': 8000,
                },
                'auto_cost_reference_bandwidth': 100000,
                'maximum_paths': 16,
            }},
        })
        for expected in (
            'area 0.0.0.10 stub no-summary',
            'area 0.0.0.10 default-cost 25',
            'area 0.0.0.20 nssa',
            'area 0.0.0.20 nssa default-information-originate',
            'timers throttle spf 100 300 8000',
            'auto-cost reference-bandwidth 100000',
            'maximum-paths 16',
        ):
            self.assertIn(expected, config)

    def test_ospfv2_advanced_area_and_spf_options_reject_invalid_values(self):
        invalid = [
            {'areas': [{'id': '0.0.0.1', 'type': 'unknown'}]},
            {'areas': [{'id': '0.0.0.1', 'type': 'stub', 'default_information_originate': True}]},
            {'areas': [{'id': '0.0.0.1', 'type': 'nssa', 'no_summary': 'yes'}]},
            {'spf_timers': {'initial_delay': 500, 'initial_holdtime': 200, 'maximum_holdtime': 1000}},
            {'spf_timers': {'initial_delay': -1}},
            {'auto_cost_reference_bandwidth': 0},
            {'maximum_paths': 65},
        ]
        for options in invalid:
            with self.subTest(options=options), self.assertRaises(MODULE.ConfigError):
                MODULE.compile_frr_config({'router_id': '192.0.2.1', 'ospf': {'v2': options}})

    def test_bfd_profiles_peers_strict_bgp_and_dual_stack_ospf_tuning(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'bfd': {
                'profiles': [{
                    'name': 'fast',
                    'receive_interval': 50,
                    'transmit_interval': 50,
                    'detect_multiplier': 3,
                    'log_session_changes': True,
                }],
                'peers': [{
                    'address': '192.0.2.2',
                    'profile': 'fast',
                    'detect_multiplier': 5,
                    'label': 'uplink-primary',
                }],
            },
            'bgp': {
                'local_as': 64512,
                'maximum_paths': 32,
                'maximum_paths_ibgp': 24,
                'multipath_relax': True,
                'peer_type_multipath_relax': True,
                'neighbors': [{
                    'address': '192.0.2.2', 'remote_as': 64513,
                    'bfd': True, 'bfd_strict': True, 'bfd_profile': 'fast',
                }],
            },
            'ospf': {
                'v2': {'interfaces': [{
                    'name': 'eth0', 'area': '0', 'bfd': True,
                    'bfd_quick': True, 'bfd_multiplier': 5,
                    'bfd_min_rx_interval': 100, 'bfd_min_tx_interval': 120,
                    'bfd_profile': 'fast',
                }]},
                'v3': {'interfaces': [{
                    'name': 'eth1', 'area': '0', 'bfd': True,
                    'bfd_profile': 'fast',
                }]},
            },
        })
        for expected in (
            'bfd', 'profile fast', 'receive-interval 50', 'transmit-interval 50',
            'detect-multiplier 3', 'log-session-changes',
            'peer 192.0.2.2', 'label uplink-primary', 'detect-multiplier 5', 'no shutdown',
            'maximum-paths 32', 'maximum-paths ibgp 24',
            'bgp bestpath as-path multipath-relax',
            'bgp bestpath peer-type multipath-relax',
            'neighbor 192.0.2.2 bfd strict',
            'neighbor 192.0.2.2 bfd profile fast',
            'ip ospf bfd 5 100 120 quick',
            'ip ospf bfd profile fast',
            'ipv6 ospf6 bfd profile fast',
        ):
            self.assertIn(expected, config)

    def test_bfd_configuration_rejects_invalid_profiles_and_references(self):
        invalid_documents = [
            {'profiles': [{'name': 'bad name'}]},
            {'profiles': [{'name': 'fast', 'receive_interval': 9}]},
            {'profiles': [{'name': 'fast', 'echo_mode': True}], 'peers': [
                {'address': '192.0.2.2', 'multihop': True, 'profile': 'fast'},
            ]},
            {'profiles': [{'name': 'fast'}], 'peers': [
                {'address': '192.0.2.2', 'profile': 'missing'},
            ]},
            {'profiles': [{'name': 'fast', 'unknown_mode': True}]},
            {'peers': [{'address': '192.0.2.2', 'unexpected': True}]},
            {'peers': [{'address': '2001:db8::2', 'multihop': True}]},
            {'peers': [{'address': '192.0.2.2', 'minimum_ttl': 10}]},
            {'peers': [{'address': '192.0.2.2', 'profile': ['fast']}]},
            {'peers': [{'address': '192.0.2.2', 'label': 'invalid label'}]},
        ]
        for bfd in invalid_documents:
            with self.subTest(bfd=bfd), self.assertRaises(MODULE.ConfigError):
                MODULE.compile_frr_config({
                    'router_id': '192.0.2.1',
                    'bfd': bfd,
                    'bgp': {'local_as': 64512},
                })
        with self.assertRaises(MODULE.ConfigError):
            MODULE.compile_frr_config({
                'router_id': '192.0.2.1',
                'bgp': {'local_as': 64512, 'maximum_paths': 129},
            })

    def test_bgp_addpath_controls_are_emitted_per_address_family(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'bgp': {
                'local_as': 64512,
                'neighbors': [
                    {'address': '192.0.2.2', 'remote_as': 64513,
                     'families': ['ipv4'], 'addpath_tx': 'all',
                     'addpath_rx_paths_limit': 128},
                    {'address': '2001:db8::2', 'remote_as': 64514,
                     'families': ['ipv6'], 'addpath_tx': 3,
                     'disable_addpath_rx': True},
                    {'address': '192.0.2.3', 'remote_as': 64515,
                     'families': ['ipv4'], 'addpath_tx': 'bestpath_per_as'},
                ],
            },
        })
        self.assertIn('neighbor 192.0.2.2 addpath-tx-all-paths', config)
        self.assertIn('neighbor 192.0.2.2 addpath-rx-paths-limit 128', config)
        self.assertIn('neighbor 2001:db8::2 addpath-tx-best-selected 3', config)
        self.assertIn('neighbor 2001:db8::2 disable-addpath-rx', config)
        self.assertIn('neighbor 192.0.2.3 addpath-tx-bestpath-per-AS', config)

    def test_bgp_addpath_rejects_invalid_values(self):
        for peer in (
            {'addpath_tx': 0},
            {'addpath_tx': 7},
            {'addpath_tx': True},
            {'addpath_rx_paths_limit': 0},
            {'addpath_rx_paths_limit': 65536},
            {'disable_addpath_rx': True, 'addpath_rx_paths_limit': 10},
        ):
            with self.subTest(peer=peer), self.assertRaises(MODULE.ConfigError):
                MODULE.compile_frr_config({
                    'router_id': '192.0.2.1',
                    'bgp': {'local_as': 64512, 'neighbors': [{
                        'address': '192.0.2.2', 'remote_as': 64513, **peer,
                    }]},
                })

    def test_bfd_static_routes_echo_controls_and_bgp_strict_options(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'bfd': {
                'profiles': [{
                    'name': 'responsive',
                    'receive_interval': 80,
                    'transmit_interval': 80,
                    'detect_multiplier': 3,
                    'echo_receive_interval': 0,
                    'demand_mode': True,
                    'log_session_changes': True,
                }],
                'peers': [{
                    'address': '192.0.2.2',
                    'profile': 'responsive',
                    'echo_receive_interval': 0,
                    'echo_transmit_interval': 100,
                    'passive_mode': True,
                }],
                'static_routes': [
                    {'prefix': '198.51.100.0/24', 'gateway': '192.0.2.254', 'profile': 'responsive'},
                    {'prefix': '2001:db8:feed::/48', 'gateway': '2001:db8::fe',
                     'multihop': True, 'source': '2001:db8::1',
                     'from_prefix': '2001:db8:1::/64', 'profile': 'responsive'},
                ],
            },
            'bgp': {
                'local_as': 64512,
                'bestpath_aigp': True,
                'fast_convergence': True,
                'neighbors': [{
                    'address': '192.0.2.2', 'remote_as': 64513,
                    'bfd': True, 'bfd_strict': True, 'bfd_strict_hold_time': 0,
                    'bfd_check_control_plane_failure': True,
                    'bfd_profile': 'responsive',
                }],
            },
        })
        for expected in (
            'echo receive-interval disabled', 'echo transmit-interval 100',
            'demand-mode', 'passive-mode', 'log-session-changes',
            'ip route 198.51.100.0/24 192.0.2.254 bfd profile responsive',
            'ipv6 route 2001:db8:feed::/48 from 2001:db8:1::/64 2001:db8::fe bfd multi-hop source 2001:db8::1 profile responsive',
            'neighbor 192.0.2.2 bfd strict hold-time 0',
            'neighbor 192.0.2.2 bfd check-control-plane-failure',
            'neighbor 192.0.2.2 bfd profile responsive',
            'bgp bestpath aigp', 'bgp fast-convergence',
        ):
            self.assertIn(expected, config)

    def test_bfd_static_route_and_bgp_multihop_validation(self):
        invalid_documents = [
            {'static_routes': [{'prefix': '198.51.100.0/24', 'gateway': '2001:db8::1'}]},
            {'static_routes': [{'prefix': '198.51.100.0/24', 'gateway': '192.0.2.1', 'from_prefix': '2001:db8::/32'}]},
            {'static_routes': [{'prefix': '2001:db8::/32', 'gateway': '2001:db8::1', 'profile': 'missing'}]},
            {'static_routes': [{'prefix': '2001:db8::/32', 'gateway': '2001:db8::1', 'unexpected': True}]},
        ]
        for bfd in invalid_documents:
            with self.subTest(bfd=bfd), self.assertRaises(MODULE.ConfigError):
                MODULE.compile_frr_config({
                    'router_id': '192.0.2.1',
                    'bfd': bfd,
                    'bgp': {'local_as': 64512},
                })
        with self.assertRaises(MODULE.ConfigError):
            MODULE.compile_frr_config({
                'router_id': '192.0.2.1',
                'bgp': {'local_as': 64512, 'neighbors': [{
                    'address': '2001:db8::2', 'remote_as': 64513,
                    'ebgp_multihop': 3, 'bfd': True,
                }]},
            })

    def test_bgp_ipv6_multihop_bfd_generates_configured_peer(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'bgp': {'local_as': 64512, 'neighbors': [{
                'address': '2001:db8::2', 'remote_as': 64513,
                'families': ['ipv6'], 'ebgp_multihop': 5,
                'update_source': '2001:db8::1', 'bfd': True,
            }]},
        })
        self.assertIn('peer 2001:db8::2 multihop local-address 2001:db8::1', config)
        self.assertIn('neighbor 2001:db8::2 bfd', config)

    def test_ospfv2_bfd_tuning_requires_enabled_bfd_and_valid_intervals(self):
        invalid = [
            {'name': 'eth0', 'area': '0', 'bfd_quick': True},
            {'name': 'eth0', 'area': '0', 'bfd': True, 'bfd_multiplier': 0},
            {'name': 'eth0', 'area': '0', 'bfd': True, 'bfd_min_rx_interval': 9},
        ]
        for interface in invalid:
            with self.subTest(interface=interface), self.assertRaises(MODULE.ConfigError):
                MODULE.compile_frr_config({
                    'router_id': '192.0.2.1',
                    'ospf': {'v2': {'interfaces': [interface]}},
                })

    def test_ospfv3_advanced_convergence_areas_and_prefix_summarization(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'ospf': {'v3': {
                'interfaces': [{
                    'name': 'eth0', 'area': '0.0.0.0',
                    'network_type': 'point-to-point', 'bfd': True,
                }],
                'areas': [{
                    'id': '0.0.0.10', 'type': 'nssa', 'no_summary': True,
                    'default_information_originate': True, 'metric_type': 1,
                    'metric': 40,
                }],
                'area_ranges': [
                    {'area': '0.0.0.10', 'prefix': '2001:db8:10::/48', 'cost': 25},
                    {'area': '0.0.0.20', 'prefix': '2001:db8:20::/48', 'advertise': False},
                ],
                'spf_timers': {
                    'initial_delay': 100, 'initial_holdtime': 300, 'maximum_holdtime': 9000,
                },
                'auto_cost_reference_bandwidth': 100000,
                'maximum_paths': 32,
                'write_multiplier': 40,
                'default_information_originate': True,
                'stub_router_administrative': True,
                'log_adjacency_changes': True,
            }},
        })
        for expected in (
            'router ospf6', 'timers throttle spf 100 300 9000',
            'auto-cost reference-bandwidth 100000', 'maximum-paths 32',
            'write-multiplier 40', 'default-information originate',
            'stub-router administrative', 'log-adjacency-changes',
            'area 0.0.0.10 nssa no-summary default-information-originate metric-type 1 metric 40',
            'area 0.0.0.10 range 2001:db8:10::/48 cost 25',
            'area 0.0.0.20 range 2001:db8:20::/48 not-advertise',
            'ipv6 ospf6 network point-to-point',
        ):
            self.assertIn(expected, config)

    def test_ospfv2_nssa_external_summarization_and_forwarding_address(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'ospf': {'v2': {
                'areas': [{
                    'id': '0.0.0.10', 'type': 'nssa',
                    'suppress_fa': True,
                    'default_information_originate': True,
                }],
                'nssa_ranges': [
                    {'area': '0.0.0.10', 'prefix': '198.51.100.0/24', 'cost': 30},
                    {'area': '0.0.0.10', 'prefix': '203.0.113.0/24', 'advertise': False},
                ],
            }},
        })
        self.assertIn('area 0.0.0.10 nssa suppress-fa', config)
        self.assertIn('area 0.0.0.10 nssa default-information-originate', config)
        self.assertIn('area 0.0.0.10 nssa range 198.51.100.0/24 cost 30', config)
        self.assertIn('area 0.0.0.10 nssa range 203.0.113.0/24 not-advertise', config)

    def test_ospfv3_asbr_summary_addresses_and_aggregation_timer(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'ospf': {'v3': {
                'summary_addresses': [
                    {'prefix': '2001:db8:feed::/48', 'tag': 65001,
                     'metric': 80, 'metric_type': 1},
                    {'prefix': '2001:db8:dead::/48', 'advertise': False},
                ],
                'aggregation_timer': 30,
            }},
        })
        self.assertIn('summary-address 2001:db8:feed::/48 tag 65001 metric 80 metric-type 1', config)
        self.assertIn('summary-address 2001:db8:dead::/48 no-advertise', config)
        self.assertIn('aggregation timer 30', config)

    def test_ospfv3_nssa_external_summarization(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'ospf': {'v3': {
                'areas': [{'id': '0.0.0.10', 'type': 'nssa'}],
                'nssa_ranges': [
                    {'area': '0.0.0.10', 'prefix': '2001:db8:feed::/48', 'cost': 55},
                    {'area': '0.0.0.10', 'prefix': '2001:db8:dead::/48', 'advertise': False},
                ],
            }},
        })
        self.assertIn('area 0.0.0.10 nssa range 2001:db8:feed::/48 cost 55', config)
        self.assertIn('area 0.0.0.10 nssa range 2001:db8:dead::/48 not-advertise', config)

    def test_ospfv3_advanced_options_reject_invalid_values(self):
        invalid = [
            {'maximum_paths': 65},
            {'write_multiplier': 101},
            {'auto_cost_reference_bandwidth': 0},
            {'spf_timers': {'initial_delay': 500, 'initial_holdtime': 200, 'maximum_holdtime': 1000}},
            {'areas': [{'id': '0.0.0.1', 'type': 'unsupported'}]},
            {'areas': [{'id': '0.0.0.1', 'type': 'nssa', 'metric_type': 3}]},
            {'summary_addresses': [{'prefix': '2001:db8::/32', 'metric_type': 3}]},
            {'summary_addresses': [{'prefix': '2001:db8::/32', 'advertise': False, 'metric': 5}]},
            {'aggregation_timer': 4},
            {'area_ranges': [{'area': '0', 'prefix': '192.0.2.0/24'}]},
            {'area_ranges': [{'area': '0', 'prefix': '2001:db8::/32', 'advertise': False, 'cost': 10}]},
        ]
        for options in invalid:
            with self.subTest(options=options), self.assertRaises(MODULE.ConfigError):
                MODULE.compile_frr_config({'router_id': '192.0.2.1', 'ospf': {'v3': options}})

    def test_requires_at_least_one_routing_protocol(self):
        with self.assertRaises(MODULE.ConfigError):
            MODULE.compile_frr_config({'router_id': '192.0.2.1'})




    def test_ospfv2_lsa_throttling_and_graceful_max_metric(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'ospf': {'v2': {
                'lsa_timers': {'throttle_all': 750, 'min_arrival': 125},
                'max_metric_router_lsa': {'on_startup': 45, 'on_shutdown': 20},
            }},
        })
        self.assertIn('timers throttle lsa all 750', config)
        self.assertIn('timers lsa min-arrival 125', config)
        self.assertIn('max-metric router-lsa on-startup 45', config)
        self.assertIn('max-metric router-lsa on-shutdown 20', config)

    def test_ospfv2_lsa_and_max_metric_options_reject_invalid_values(self):
        invalid = [
            {'lsa_timers': {'throttle_all': 5001}},
            {'lsa_timers': {'min_arrival': -1}},
            {'max_metric_router_lsa': {'on_startup': 4}},
            {'max_metric_router_lsa': {'on_shutdown': 101}},
            {'max_metric_router_lsa': {'administrative': True, 'on_startup': 30}},
        ]
        for options in invalid:
            with self.subTest(options=options), self.assertRaises(MODULE.ConfigError):
                MODULE.compile_frr_config({
                    'router_id': '192.0.2.1', 'ospf': {'v2': options},
                })




    def test_bgp_graceful_restart_and_llgr_timers(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'bgp': {
                'local_as': 64512,
                'graceful_restart': {
                    'enabled': True, 'restart_time': 180,
                    'stalepath_time': 300, 'select_defer_time': 60,
                    'rib_stale_time': 240, 'notification': True,
                },
                'long_lived_graceful_restart_stale_time': 86400,
            },
        })
        for expected in (
            'bgp graceful-restart',
            'bgp graceful-restart restart-time 180',
            'bgp graceful-restart stalepath-time 300',
            'bgp graceful-restart select-defer-time 60',
            'bgp graceful-restart rib-stale-time 240',
            'bgp graceful-restart notification',
            'bgp long-lived-graceful-restart stale-time 86400',
        ):
            self.assertIn(expected, config)

    def test_bgp_graceful_restart_rejects_invalid_timers(self):
        invalid = [
            {'graceful_restart': {'restart_time': -1}},
            {'graceful_restart': {'stalepath_time': 4096}},
            {'graceful_restart': {'select_defer_time': 3601}},
            {'graceful_restart': {'rib_stale_time': 0}},
            {'graceful_restart': {'notification': 'yes'}},
            {'long_lived_graceful_restart_stale_time': 0},
            {'long_lived_graceful_restart_stale_time': 4294967296},
        ]
        for options in invalid:
            with self.subTest(options=options), self.assertRaises(MODULE.ConfigError):
                MODULE.compile_frr_config({
                    'router_id': '192.0.2.1', 'bgp': {'local_as': 64512, **options},
                })




    def test_ospfv3_graceful_restart_and_helper_controls(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'ospf': {'v3': {'graceful_restart': {
                'enabled': True, 'grace_period': 180,
                'helper_enabled': True, 'helper_router_id': '192.0.2.2',
                'helper_strict_lsa_checking': True,
                'helper_supported_grace_time': 300, 'helper_planned_only': True,
            }}},
        })
        for expected in (
            'graceful-restart grace-period 180',
            'graceful-restart helper enable 192.0.2.2',
            'graceful-restart helper strict-lsa-checking',
            'graceful-restart helper supported-grace-time 300',
            'graceful-restart helper planned-only',
        ):
            self.assertIn(expected, config)

    def test_ospfv3_graceful_restart_rejects_invalid_options(self):
        invalid = [
            {'enabled': 'yes'},
            {'grace_period': 0},
            {'helper_enabled': 'true'},
            {'helper_router_id': '2001:db8::1'},
            {'helper_supported_grace_time': 9},
            {'helper_enabled': False, 'helper_router_id': '192.0.2.2'},
        ]
        for options in invalid:
            with self.subTest(options=options), self.assertRaises(MODULE.ConfigError):
                MODULE.compile_frr_config({
                    'router_id': '192.0.2.1', 'ospf': {'v3': {'graceful_restart': options}},
                })




    def test_ospfv3_lsa_min_arrival_timer(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'ospf': {'v3': {'lsa_min_arrival': 250}},
        })
        self.assertIn('timers lsa min-arrival 250', config)

    def test_ospfv3_lsa_min_arrival_timer_rejects_out_of_range(self):
        for value in (-1, 600001, True):
            with self.subTest(value=value), self.assertRaises(MODULE.ConfigError):
                MODULE.compile_frr_config({
                    'router_id': '192.0.2.1',
                    'ospf': {'v3': {'lsa_min_arrival': value}},
                })




    def test_bgp_advanced_restart_and_queue_controls(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'bgp': {
                'local_as': 64512,
                'preserve_fw_state': True,
                'graceful_shutdown': True,
                'advertisement_delay': 90,
                'input_queue_limit': 100000,
                'output_queue_limit': 200000,
            },
        })
        for expected in (
            'bgp graceful-restart preserve-fw-state',
            'bgp graceful-shutdown',
            'bgp advertisement-delay 90',
            'bgp input-queue-limit 100000',
            'bgp output-queue-limit 200000',
        ):
            self.assertIn(expected, config)

    def test_bgp_advanced_restart_and_queue_controls_reject_invalid_values(self):
        invalid = [
            {'preserve_fw_state': 'yes'},
            {'graceful_shutdown': 1},
            {'advertisement_delay': 0},
            {'advertisement_delay': 3601},
            {'input_queue_limit': 0},
            {'output_queue_limit': 4294967296},
        ]
        for options in invalid:
            with self.subTest(options=options), self.assertRaises(MODULE.ConfigError):
                MODULE.compile_frr_config({
                    'router_id': '192.0.2.1', 'bgp': {'local_as': 64512, **options},
                })


    def test_net_melli_domestic_profile_prioritizes_domestic_routes_and_enables_bfd(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'bgp': {'local_as': 64512, 'neighbors': [
                {'address': '192.0.2.2', 'remote_as': 64513},
                {'address': '192.0.2.3', 'remote_as': 64514},
            ]},
            'net_melli': {
                'enabled': True, 'active_profile': 'domestic',
                'domestic_neighbors': ['192.0.2.2'],
                'international_neighbors': ['192.0.2.3'],
            },
        })
        self.assertIn('neighbor 192.0.2.2 bfd', config)
        self.assertIn('neighbor 192.0.2.3 bfd', config)
        self.assertIn('set local-preference 300', config)
        self.assertIn('set local-preference 100', config)


    def test_net_melli_global_profile_prefers_international_paths(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'bgp': {'local_as': 64512, 'neighbors': [
                {'address': '192.0.2.2', 'remote_as': 64513},
                {'address': '192.0.2.3', 'remote_as': 64514},
            ]},
            'net_melli': {'enabled': True, 'active_profile': 'global',
                          'domestic_neighbors': ['192.0.2.2'],
                          'international_neighbors': ['192.0.2.3']},
        })
        self.assertIn('set local-preference 100', config)
        self.assertIn('set local-preference 300', config)

    def test_net_melli_rejects_malformed_profile_and_peer_policy_types(self):
        base = {'router_id': '192.0.2.1', 'bgp': {'local_as': 64512, 'neighbors': [
            {'address': '192.0.2.2', 'remote_as': 64513},
        ]}}
        invalid = [
            {'active_profile': [], 'domestic_neighbors': ['192.0.2.2']},
        ]
        for profile in invalid:
            with self.subTest(profile=profile), self.assertRaises(MODULE.ConfigError):
                MODULE.compile_frr_config({**base, 'net_melli': profile})
        malformed_peer = {'address': '192.0.2.2', 'remote_as': 64513,
                          'ipv4_import_policy': 'not-an-object'}
        with self.assertRaises(MODULE.ConfigError):
            MODULE.compile_frr_config({
                'router_id': '192.0.2.1',
                'bgp': {'local_as': 64512, 'neighbors': [malformed_peer]},
                'net_melli': {'enabled': True, 'domestic_neighbors': ['192.0.2.2']},
            })

    def test_net_melli_profile_uses_configured_bfd_profiles(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'bgp': {'local_as': 64512, 'neighbors': [
                {'address': '192.0.2.2', 'remote_as': 64513},
            ]},
            'bfd': {'profiles': [{'name': 'domestic-fast', 'receive_interval': 100,
                                  'transmit_interval': 100, 'detect_multiplier': 3}]},
            'net_melli': {'enabled': True, 'active_profile': 'domestic',
                          'domestic_neighbors': ['192.0.2.2'],
                          'domestic_bfd_profile': 'domestic-fast'},
        })
        self.assertIn('neighbor 192.0.2.2 bfd profile domestic-fast', config)
        self.assertIn('profile domestic-fast', config)

    def test_net_melli_rejects_conflicting_roles_and_unknown_profile(self):
        base = {'router_id': '192.0.2.1', 'bgp': {'local_as': 64512, 'neighbors': [
            {'address': '192.0.2.2', 'remote_as': 64513},
        ]}}
        for profile in (
            {'enabled': True, 'domestic_neighbors': ['192.0.2.2'],
             'international_neighbors': ['192.0.2.2']},
            {'enabled': True, 'domestic_neighbors': ['192.0.2.2'],
             'domestic_bfd_profile': 'missing'},
            {'enabled': True, 'active_profile': 'unknown', 'domestic_neighbors': ['192.0.2.2']},
        ):
            with self.subTest(profile=profile), self.assertRaises(MODULE.ConfigError):
                MODULE.compile_frr_config({**base, 'net_melli': profile})

    def test_net_melli_bfd_works_without_any_password_or_keychain(self):
        config = MODULE.compile_frr_config({
            "router_id": "192.0.2.1",
            "bgp": {"local_as": 64512, "neighbors": [
                {"address": "192.0.2.2", "remote_as": 64513}
            ]},
            "net_melli": {
                "enabled": True,
                "active_profile": "domestic",
                "domestic_neighbors": ["192.0.2.2"],
                "domestic_ospf_interfaces": ["eth0"],
                "international_ospf_interfaces": ["eth1"]
            },
            "ospf": {"v2": {"interfaces": [
                {"name": "eth0", "area": "0"},
                {"name": "eth1", "area": "0"}
            ]}}
        })
        self.assertIn("neighbor 192.0.2.2 bfd", config)
        self.assertIn("ip ospf bfd", config)
        self.assertIn("interface eth0", config)
        self.assertNotIn("key chain", config)
        self.assertNotIn("authentication key-chain", config)
        self.assertNotIn("key-string", config)

    def test_ospfv3_bfd_profile_is_rendered(self):
        config = MODULE.compile_frr_config({
            'router_id': '192.0.2.1',
            'ospf': {'v3': {'interfaces': [
                {'name': 'eth0', 'area': '0.0.0.0', 'bfd': True, 'bfd_profile': 'fast'}
            ]}},
            'bfd': {'profiles': [{'name': 'fast', 'receive_interval': 100,
                                  'transmit_interval': 100, 'detect_multiplier': 3}]},
        })
        self.assertIn('ipv6 ospf6 bfd profile fast', config)

    
    def test_bfd_keychain_authentication_is_rendered_and_bound_to_net_melli_profiles(self):
        config = MODULE.compile_frr_config({
            "router_id": "192.0.2.1",
            "bgp": {"local_as": 64512, "neighbors": [
                {"address": "192.0.2.2", "remote_as": 64513, "families": ["ipv4"]}
            ]},
            "bfd": {
                "key_chains": [{"name": "king-domestic-auth", "keys": [
                    {"id": 7, "key_string": "KingBfdKey2026", "algorithm": "sha-1"}
                ]}],
                "profiles": [{"name": "domestic-fast", "receive_interval": 100,
                    "transmit_interval": 100, "detect_multiplier": 3,
                    "authentication_key_chain": "king-domestic-auth",
                    "authentication_meticulous": True}],
            },
            "net_melli": {"enabled": True, "active_profile": "domestic",
                "domestic_neighbors": ["192.0.2.2"],
                "domestic_bfd_profile": "domestic-fast"},
            "ospf": {"v2": {"interfaces": [{"name": "eth0", "area": "0",
                "bfd": True, "bfd_profile": "domestic-fast"}]},
                "v3": {"interfaces": [{"name": "eth1", "area": "0",
                "bfd": True, "bfd_profile": "domestic-fast"}]}},
        })
        self.assertIn("key chain king-domestic-auth", config)
        self.assertIn("key-string KingBfdKey2026", config)
        self.assertIn("cryptographic-algorithm sha-1", config)
        self.assertIn("authentication key-chain king-domestic-auth", config)
        self.assertIn("authentication algorithm meticulous", config)
        self.assertIn("neighbor 192.0.2.2 bfd", config)
        self.assertIn("profile domestic-fast", config)
        self.assertIn("ip ospf bfd profile domestic-fast", config)
        self.assertIn("ipv6 ospf6 bfd profile domestic-fast", config)

    def test_bfd_authentication_rejects_oversized_and_unknown_keychains(self):
        base = {"router_id": "192.0.2.1", "bgp": {"local_as": 64512}}
        oversized = {**base, "bfd": {"key_chains": [{"name": "k", "keys": [
            {"id": 1, "key_string": "x" * 21, "algorithm": "sha-1"}]}]}}
        with self.assertRaises(MODULE.ConfigError):
            MODULE.compile_frr_config(oversized)
        unknown = {**base, "bfd": {"profiles": [{"name": "p",
            "authentication_key_chain": "missing"}]}}
        with self.assertRaises(MODULE.ConfigError):
            MODULE.compile_frr_config(unknown)
 
    def test_bfd_key_environment_reference_and_key_id_zero(self):
        with patch.dict(os.environ, {"KING_BFD_SECRET": "0123456789abcdef0123"}):
            config = MODULE.compile_frr_config({
                "router_id": "192.0.2.1",
                "bgp": {"local_as": 64512},
                "bfd": {"key_chains": [{"name": "king-auth", "keys": [
                    {"id": 0, "key_env": "KING_BFD_SECRET", "algorithm": "sha-1"}
                ]}]},
            })
        self.assertIn(" key 0", config)
        self.assertIn("key-string 0123456789abcdef0123", config)

    def test_bfd_meticulous_requires_keyed_sha_authentication(self):
        with self.assertRaises(MODULE.ConfigError):
            MODULE.compile_frr_config({
                "router_id": "192.0.2.1",
                "bgp": {"local_as": 64512},
                "bfd": {
                    "key_chains": [{"name": "clear-only", "keys": [
                        {"id": 1, "key_string": "clearpass", "algorithm": "cleartext"}
                    ]}],
                    "profiles": [{"name": "strict", "authentication_key_chain": "clear-only",
                                  "authentication_meticulous": True}],
                },
            })

    
    def test_bfd_hmac_sha1_keychain_is_supported_for_ipv4_ipv6_and_net_melli(self):
        config = MODULE.compile_frr_config({
            "router_id": "192.0.2.1",
            "bgp": {"local_as": 64512, "neighbors": [
                {"address": "192.0.2.2", "remote_as": 64513, "families": ["ipv4", "ipv6"]}
            ]},
            "bfd": {
                "key_chains": [{"name": "king-hmac", "keys": [
                    {"id": 0, "key_string": "hmac-key-0123456789", "algorithm": "hmac-sha-1"}
                ]}],
                "profiles": [{"name": "netmelli-auth", "receive_interval": 300,
                    "transmit_interval": 300, "detect_multiplier": 3,
                    "authentication_key_chain": "king-hmac",
                    "authentication_meticulous": True}],
            },
            "net_melli": {"enabled": True, "active_profile": "domestic",
                "domestic_neighbors": ["192.0.2.2"],
                "domestic_bfd_profile": "netmelli-auth"},
            "ospf": {"v2": {"interfaces": [{"name": "eth0", "area": "0",
                "bfd": True, "bfd_quick": True, "bfd_profile": "netmelli-auth"}]},
                "v3": {"interfaces": [{"name": "eth1", "area": "0",
                "bfd": True, "bfd_profile": "netmelli-auth"}]}},
        })
        self.assertIn("cryptographic-algorithm hmac-sha-1", config)
        self.assertIn("authentication key-chain king-hmac", config)
        self.assertIn("authentication algorithm meticulous", config)
        self.assertIn("neighbor 192.0.2.2 bfd", config)
        self.assertIn("ip ospf bfd quick", config)
        self.assertIn("ip ospf bfd profile netmelli-auth", config)
        self.assertIn("ipv6 ospf6 bfd profile netmelli-auth", config)
        self.assertIn("neighbor 192.0.2.2 activate", config)



    def test_net_melli_classifies_ospf_v2_v3_interfaces_and_enables_role_bfd(self):
        config = MODULE.compile_frr_config({
            "router_id": "192.0.2.1",
            "bgp": {"local_as": 64512, "neighbors": [
                {"address": "192.0.2.2", "remote_as": 64513},
                {"address": "192.0.2.3", "remote_as": 64514},
            ]},
            "bfd": {"profiles": [
                {"name": "domestic-fast", "receive_interval": 100,
                 "transmit_interval": 100, "detect_multiplier": 3},
                {"name": "international-stable", "receive_interval": 1000,
                 "transmit_interval": 1000, "detect_multiplier": 5},
            ]},
            "net_melli": {
                "enabled": True,
                "active_profile": "domestic",
                "domestic_neighbors": ["192.0.2.2"],
                "international_neighbors": ["192.0.2.3"],
                "domestic_bfd_profile": "domestic-fast",
                "international_bfd_profile": "international-stable",
                "domestic_ospf_interfaces": ["eth0", "eth2"],
                "international_ospf_interfaces": ["eth1"],
                "domestic_ospf_bfd_quick": True,
                "international_ospf_bfd_quick": False,
            },
            "ospf": {
                "v2": {"interfaces": [
                    {"name": "eth0", "area": "0"},
                    {"name": "eth1", "area": "0"},
                ]},
                "v3": {"interfaces": [
                    {"name": "eth2", "area": "0.0.0.0"},
                ]},
            },
        })
        self.assertIn("interface eth0", config)
        self.assertIn("ip ospf bfd quick", config)
        self.assertIn("ip ospf bfd profile domestic-fast", config)
        self.assertIn("interface eth1", config)
        self.assertIn("ip ospf bfd profile international-stable", config)
        self.assertNotIn("ip ospf bfd quick", config.split("interface eth1", 1)[1].split("!", 1)[0])
        self.assertIn("interface eth2", config)
        self.assertIn("ipv6 ospf6 bfd profile domestic-fast", config)
        self.assertIn("ip ospf cost 10", config.split("interface eth0", 1)[1].split("!", 1)[0])
        self.assertIn("ip ospf cost 100", config.split("interface eth1", 1)[1].split("!", 1)[0])
        self.assertIn("ipv6 ospf6 cost 10", config.split("interface eth2", 1)[1].split("!", 1)[0])
        self.assertIn("neighbor 192.0.2.2 bfd", config)
        self.assertIn("neighbor 192.0.2.3 bfd", config)

    def test_net_melli_rejects_duplicate_or_conflicting_ospf_interface_roles(self):
        base = {
            "router_id": "192.0.2.1",
            "bgp": {"local_as": 64512, "neighbors": [
                {"address": "192.0.2.2", "remote_as": 64513},
            ]},
            "ospf": {"v2": {"interfaces": [
                {"name": "eth0", "area": "0", "bfd": True,
                 "bfd_profile": "manual-profile"},
            ]}},
        }
        with self.assertRaises(MODULE.ConfigError):
            MODULE.compile_frr_config({**base, "net_melli": {
                "enabled": True, "domestic_neighbors": ["192.0.2.2"],
                "domestic_ospf_interfaces": ["eth0"],
                "domestic_ospf_bfd_profile": "role-profile",
            }, "bfd": {"profiles": [
                {"name": "manual-profile"}, {"name": "role-profile"},
            ]}})
        with self.assertRaises(MODULE.ConfigError):
            MODULE.compile_frr_config({**base, "net_melli": {
                "enabled": True, "domestic_neighbors": ["192.0.2.2"],
                "domestic_ospf_interfaces": ["eth0"],
                "international_ospf_interfaces": ["eth0"],
            }})

    def test_net_melli_ospf_costs_are_configurable_for_v2_and_v3(self):
        config = MODULE.compile_frr_config({
            "router_id": "192.0.2.1",
            "bgp": {"local_as": 64512, "neighbors": [
                {"address": "192.0.2.2", "remote_as": 64513},
            ]},
            "net_melli": {
                "enabled": True, "domestic_neighbors": ["192.0.2.2"],
                "domestic_ospf_interfaces": ["eth0"],
                "international_ospf_interfaces": ["eth1"],
                "domestic_ospf_cost": 7, "international_ospf_cost": 250,
            },
            "ospf": {"v2": {"interfaces": [
                {"name": "eth0", "area": "0"},
                {"name": "eth1", "area": "0"},
            ]}, "v3": {"interfaces": [
                {"name": "eth0", "area": "0"},
                {"name": "eth1", "area": "0"},
            ]}},
        })
        self.assertIn("ip ospf cost 7", config)
        self.assertIn("ip ospf cost 250", config)
        self.assertIn("ipv6 ospf6 cost 7", config)
        self.assertIn("ipv6 ospf6 cost 250", config)

    def test_net_melli_bgp_bfd_strict_is_configurable_per_route_role(self):
        config = MODULE.compile_frr_config({
            "router_id": "192.0.2.1",
            "bgp": {"local_as": 64512, "graceful_restart": {"enabled": True},
                "neighbors": [
                    {"address": "192.0.2.2", "remote_as": 64513},
                    {"address": "192.0.2.3", "remote_as": 64514},
                ]},
            "net_melli": {
                "enabled": True,
                "domestic_neighbors": ["192.0.2.2"],
                "international_neighbors": ["192.0.2.3"],
                "domestic_bgp_bfd_strict": True,
                "domestic_bgp_bfd_strict_hold_time": 5,
                "international_bgp_bfd_strict": False,
            },
        })
        self.assertIn("neighbor 192.0.2.2 bfd strict hold-time 5", config)
        self.assertIn("neighbor 192.0.2.3 bfd", config)
        self.assertNotIn("neighbor 192.0.2.3 bfd strict", config)
        self.assertNotIn("neighbor 192.0.2.2 bfd check-control-plane-failure", config)
        self.assertIn("neighbor 192.0.2.3 bfd check-control-plane-failure", config)

    def test_net_melli_bgp_bfd_strict_hold_time_requires_strict_mode(self):
        with self.assertRaises(MODULE.ConfigError):
            MODULE.compile_frr_config({
                "router_id": "192.0.2.1",
                "bgp": {"local_as": 64512, "neighbors": [
                    {"address": "192.0.2.2", "remote_as": 64513},
                ]},
                "net_melli": {
                    "enabled": True, "domestic_neighbors": ["192.0.2.2"],
                    "domestic_bgp_bfd_strict_hold_time": 5,
                },
            })

    def test_net_melli_bfd_is_gr_aware_when_graceful_restart_is_enabled(self):
        config = MODULE.compile_frr_config({
            "router_id": "192.0.2.1",
            "bgp": {
                "local_as": 64512,
                "graceful_restart": {"enabled": True, "restart_time": 120},
                "neighbors": [
                    {"address": "192.0.2.2", "remote_as": 64513},
                    {"address": "192.0.2.3", "remote_as": 64514,
                     "bfd_check_control_plane_failure": False},
                ],
            },
            "net_melli": {
                "enabled": True, "domestic_neighbors": ["192.0.2.2"],
                "international_neighbors": ["192.0.2.3"],
            },
        })
        domestic = config.split("neighbor 192.0.2.2 remote-as", 1)[1].split("!", 1)[0]
        international = config.split("neighbor 192.0.2.3 remote-as", 1)[1].split("!", 1)[0]
        self.assertIn("neighbor 192.0.2.2 bfd check-control-plane-failure", config)
        self.assertNotIn("neighbor 192.0.2.3 bfd check-control-plane-failure", config)
        self.assertIn("neighbor 192.0.2.3 bfd", international)

    def test_net_melli_global_profile_reverses_default_ospf_cost_preference(self):
        config = MODULE.compile_frr_config({
            "router_id": "192.0.2.1",
            "bgp": {"local_as": 64512, "neighbors": [
                {"address": "192.0.2.2", "remote_as": 64513},
                {"address": "192.0.2.3", "remote_as": 64514},
            ]},
            "net_melli": {
                "enabled": True, "active_profile": "global",
                "domestic_neighbors": ["192.0.2.2"],
                "international_neighbors": ["192.0.2.3"],
                "domestic_ospf_interfaces": ["eth0"],
                "international_ospf_interfaces": ["eth1"],
            },
            "ospf": {"v2": {"interfaces": [
                {"name": "eth0", "area": "0"},
                {"name": "eth1", "area": "0"},
            ]}},
        })
        domestic = config.split("interface eth0", 1)[1].split("!", 1)[0]
        international = config.split("interface eth1", 1)[1].split("!", 1)[0]
        self.assertIn("ip ospf cost 100", domestic)
        self.assertIn("ip ospf cost 10", international)
        self.assertIn("set local-preference 100", config)
        self.assertIn("set local-preference 300", config)

    def test_net_melli_ospf_cost_rejects_conflicting_interface_override(self):
        base = {
            "router_id": "192.0.2.1",
            "bgp": {"local_as": 64512, "neighbors": [
                {"address": "192.0.2.2", "remote_as": 64513},
            ]},
            "net_melli": {
                "enabled": True, "domestic_neighbors": ["192.0.2.2"],
                "domestic_ospf_interfaces": ["eth0"], "domestic_ospf_cost": 20,
            },
            "ospf": {"v2": {"interfaces": [
                {"name": "eth0", "area": "0", "cost": 30},
            ]}},
        }
        with self.assertRaises(MODULE.ConfigError):
            MODULE.compile_frr_config(base)

    def test_net_melli_ospf_cost_requires_valid_frr_interface_cost(self):
        for invalid in (0, 65536, True, "10"):
            with self.subTest(invalid=invalid):
                with self.assertRaises(MODULE.ConfigError):
                    MODULE.compile_frr_config({
                        "router_id": "192.0.2.1",
                        "bgp": {"local_as": 64512, "neighbors": [
                            {"address": "192.0.2.2", "remote_as": 64513},
                        ]},
                        "net_melli": {
                            "enabled": True, "domestic_neighbors": ["192.0.2.2"],
                            "domestic_ospf_interfaces": ["eth0"],
                            "domestic_ospf_cost": invalid,
                        },
                        "ospf": {"v2": {"interfaces": [
                            {"name": "eth0", "area": "0"},
                        ]}},
                    })

    def test_net_melli_ospf_quick_requires_boolean(self):
        with self.assertRaises(MODULE.ConfigError):
            MODULE.compile_frr_config({
                "router_id": "192.0.2.1",
                "bgp": {"local_as": 64512, "neighbors": [
                    {"address": "192.0.2.2", "remote_as": 64513},
                ]},
                "net_melli": {
                    "enabled": True, "domestic_neighbors": ["192.0.2.2"],
                    "domestic_ospf_interfaces": ["eth0"],
                    "domestic_ospf_bfd_quick": "yes",
                },
                "ospf": {"v2": {"interfaces": [{"name": "eth0", "area": "0"}]}},
            })


    def test_bfd_profile_supports_minimum_ttl_for_multihop_sessions(self):
        config = MODULE.compile_frr_config({
            "router_id": "192.0.2.1",
            "bgp": {"local_as": 64512, "neighbors": [
                {"address": "198.51.100.2", "remote_as": 64513,
                 "ebgp_multihop": 5, "update_source": "192.0.2.1",
                 "bfd": True, "bfd_profile": "netmelli-international"},
            ]},
            "bfd": {"profiles": [{
                "name": "netmelli-international",
                "receive_interval": 1000,
                "transmit_interval": 1000,
                "detect_multiplier": 5,
                "minimum_ttl": 240,
            }]},
        })
        self.assertIn(" profile netmelli-international", config)
        self.assertIn("  minimum-ttl 240", config)
        self.assertIn("  profile netmelli-international", config)

    def test_bfd_profile_minimum_ttl_uses_protocol_range(self):
        for value in (0, 255, 256):
            with self.subTest(value=value):
                with self.assertRaises(MODULE.ConfigError):
                    MODULE.compile_frr_config({
                        "router_id": "192.0.2.1",
                        "bgp": {"local_as": 64512},
                        "bfd": {"profiles": [{
                            "name": "ttl-profile", "minimum_ttl": value,
                        }]},
                    })

    def test_bgp_peer_password_is_opt_in_and_emitted_per_neighbor(self):
        config = MODULE.compile_frr_config({
            "router_id": "192.0.2.1",
            "bgp": {"local_as": 64512, "neighbors": [
                {"address": "198.51.100.2", "remote_as": 64513,
                 "password": "PeerSecret-2026"},
                {"address": "198.51.100.3", "remote_as": 64514},
            ]},
        })
        self.assertIn("neighbor 198.51.100.2 password PeerSecret-2026", config)
        self.assertNotIn("neighbor 198.51.100.3 password", config)

    def test_bgp_peer_password_rejects_unsafe_values(self):
        for value in ("", "has space", "bad;command", True, 123):
            with self.subTest(value=value), self.assertRaises(MODULE.ConfigError):
                MODULE.compile_frr_config({
                    "router_id": "192.0.2.1",
                    "bgp": {"local_as": 64512, "neighbors": [
                        {"address": "198.51.100.2", "remote_as": 64513,
                         "password": value},
                    ]},
                })

    def test_ospfv2_message_digest_auth_is_opt_in_per_interface(self):
        config = MODULE.compile_frr_config({
            "router_id": "192.0.2.1",
            "ospf": {"v2": {"interfaces": [
                {"name": "eth0", "area": "0", "authentication_key": "OspfKey-2026",
                 "authentication_key_id": 7},
                {"name": "eth1", "area": "0"},
            ]}},
        })
        self.assertIn("ip ospf authentication message-digest", config)
        self.assertIn("ip ospf message-digest-key 7 md5 OspfKey-2026", config)
        self.assertEqual(config.count("ip ospf authentication message-digest"), 1)

    def test_ospfv2_message_digest_auth_rejects_invalid_key_and_key_id(self):
        invalid_interfaces = [
            {"name": "eth0", "authentication_key_id": 7},
            {"name": "eth0", "authentication_key": ""},
            {"name": "eth0", "authentication_key": "key with spaces"},
            {"name": "eth0", "authentication_key": "x" * 17},
            {"name": "eth0", "authentication_key": "valid", "authentication_key_id": 0},
            {"name": "eth0", "authentication_key": "valid", "authentication_key_id": 256},
            {"name": "eth0", "authentication_key": "valid", "authentication_key_id": True},
        ]
        for interface in invalid_interfaces:
            with self.subTest(interface=interface), self.assertRaises(MODULE.ConfigError):
                MODULE.compile_frr_config({
                    "router_id": "192.0.2.1",
                    "ospf": {"v2": {"interfaces": [{**interface, "area": "0"}]}},
                })

if __name__ == '__main__':
    unittest.main()
