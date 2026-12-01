import importlib.util
import unittest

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
        self.assertIn('ip ospf bfd', config)
        self.assertIn('ipv6 ospf6 bfd', config)
        self.assertIn('route-map KING-IPV4-IN-RM-192_0_2_2', config)
        self.assertLess(config.index('ip prefix-list'), config.index('router bgp'))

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

    def test_requires_at_least_one_routing_protocol(self):
        with self.assertRaises(MODULE.ConfigError):
            MODULE.compile_frr_config({'router_id': '192.0.2.1'})


if __name__ == '__main__':
    unittest.main()
