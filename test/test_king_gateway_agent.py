import importlib.util
import hashlib
import io
import unittest
import sys
from email.message import Message
from pathlib import Path
from unittest.mock import patch
import subprocess

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

SPEC = importlib.util.spec_from_file_location('king_gateway_agent', 'tools/king_gateway_agent.py')
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class KingGatewayAgentTests(unittest.TestCase):
    def test_normalizes_and_validates_owner_fingerprints(self):
        raw = ':'.join(['ab'] * 32)
        self.assertEqual(MODULE.normalize_fingerprint(raw), 'ab' * 32)
        self.assertEqual(MODULE.parse_fingerprints(raw), frozenset({'ab' * 32}))
        with self.assertRaises(ValueError):
            MODULE.parse_fingerprints('not-a-fingerprint')

    def test_config_digest_is_stable_across_key_order(self):
        self.assertEqual(
            MODULE.config_digest({'router_id': '192.0.2.1', 'bgp': {'local_as': 64512}}),
            MODULE.config_digest({'bgp': {'local_as': 64512}, 'router_id': '192.0.2.1'}),
        )

    def test_nonce_guard_rejects_stale_replayed_and_malformed_requests(self):
        guard = MODULE.NonceGuard(ttl_seconds=60, max_entries=2)
        now = 1_800_000_000
        nonce = 'A' * 24
        self.assertTrue(guard.accept(str(now), nonce, now=now))
        self.assertFalse(guard.accept(str(now), nonce, now=now))
        self.assertFalse(guard.accept(str(now - 301), 'B' * 24, now=now))
        self.assertFalse(guard.accept(str(now), 'short', now=now))
        self.assertTrue(guard.accept(str(now), 'C' * 24, now=now))
        # A full live replay window rejects new entries instead of evicting
        # an unexpired nonce that could then be replayed.
        self.assertFalse(guard.accept(str(now), 'D' * 24, now=now))
        self.assertFalse(guard.accept(str(now), nonce, now=now))
        self.assertTrue(guard.accept(str(now + 61), 'D' * 24, now=now + 61))
        self.assertLessEqual(len(guard._seen), 2)

    def test_status_collects_real_read_only_protocol_commands(self):
        calls = []
        def fake_run(command, **kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(command, 0, stdout='fixture-output', stderr='')
        with patch.object(MODULE.shutil, 'which', side_effect=lambda name: '/usr/bin/' + name), \
             patch.object(MODULE.subprocess, 'run', side_effect=fake_run):
            status = MODULE.collect_frr_status()
        self.assertEqual(set(status), {
            'service', 'bgp', 'bgp_neighbors', 'bgp_ipv4_routes', 'bgp_ipv6_routes',
            'ospf_v2', 'ospf_v2_interfaces', 'ospf_v3', 'ospf_v3_interfaces',
            'bgp_summary_json', 'ospf_v2_json', 'ospf_v3_json',
            'bfd', 'bfd_json', 'bfd_brief', 'bfd_counters', 'bfd_counters_json',
            'bfd_static_routes', 'bfd_distributed', 'ipv4_rib', 'ipv6_rib',
            'runtime_evidence',
        })
        self.assertTrue(all(item['returncode'] == 0 for name, item in status.items() if name != 'runtime_evidence'))
        self.assertIn('runtime_adjacency_verified', status['runtime_evidence'])
        self.assertIn('tunnel_traffic_verified', status['runtime_evidence'])
        captured_at = status['runtime_evidence']['captured_at']
        self.assertTrue(captured_at.endswith('Z'))
        self.assertIsNotNone(MODULE.datetime.fromisoformat(captured_at.replace('Z', '+00:00')))
        self.assertIn(['/usr/bin/vtysh', '-c', 'show bgp summary'], calls)
        self.assertIn(['/usr/bin/vtysh', '-c', 'show bgp summary json'], calls)
        self.assertIn(['/usr/bin/vtysh', '-c', 'show ip ospf neighbor json'], calls)
        self.assertIn(['/usr/bin/vtysh', '-c', 'show ipv6 ospf6 neighbor json'], calls)
        self.assertIn(['/usr/bin/vtysh', '-c', 'show bfd peers counters json'], calls)
        self.assertFalse(status['runtime_evidence']['runtime_adjacency_verified'])
        self.assertFalse(status['runtime_evidence']['tunnel_traffic_verified'])
        self.assertFalse(status['runtime_evidence']['tunnel_traffic_probe']['verified'])
        self.assertIn(['/usr/bin/vtysh', '-c', 'show ip ospf neighbor'], calls)
        self.assertIn(['/usr/bin/vtysh', '-c', 'show ipv6 ospf6 neighbor'], calls)
        self.assertIn(['/usr/bin/vtysh', '-c', 'show bfd peers'], calls)
        self.assertIn(['/usr/bin/vtysh', '-c', 'show bgp neighbors established'], calls)
        self.assertIn(['/usr/bin/vtysh', '-c', 'show ip ospf interface'], calls)
        self.assertIn(['/usr/bin/vtysh', '-c', 'show ipv6 ospf6 interface'], calls)
        self.assertIn(['/usr/bin/vtysh', '-c', 'show bfd peers json'], calls)
        self.assertIn(['/usr/bin/vtysh', '-c', 'show bfd peers brief json'], calls)
        self.assertIn(['/usr/bin/vtysh', '-c', 'show bfd peers counters'], calls)
        self.assertIn(['/usr/bin/vtysh', '-c', 'show bfd static route json'], calls)
        self.assertIn(['/usr/bin/vtysh', '-c', 'show bfd distributed'], calls)
        self.assertNotIn('apply', ' '.join(' '.join(call) for call in calls))


    def test_apply_endpoint_calls_real_apply_path_with_owner_identity(self):
        import time
        fingerprint = hashlib.sha256(b'owner-cert-fixture').hexdigest()
        state = MODULE.AgentState(
            frozenset({fingerprint}), Path('/tmp/frr.conf'), Path('/tmp/frr-backups'),
            Path('/tmp/king-gateway-audit.jsonl'),
        )
        handler_type = MODULE.make_handler(state)
        handler = handler_type.__new__(handler_type)
        class Connection:
            def getpeercert(self, binary_form=False):
                return b'owner-cert-fixture' if binary_form else None
        handler.connection = Connection()
        handler.headers = Message()
        handler.headers['Content-Type'] = 'application/json'
        body = b'{"config":{"router_id":"192.0.2.1","bgp":{"local_as":64512}}}'
        handler.headers['Content-Length'] = str(len(body))
        handler.headers['X-King-Timestamp'] = str(int(time.time()))
        handler.headers['X-King-Nonce'] = 'N' * 24
        handler.headers['X-King-Request-Nonce'] = 'R' * 43
        handler.rfile = io.BytesIO(body)
        handler.wfile = io.BytesIO()
        handler.path = '/v1/config/apply'
        responses = []
        handler.send_response = lambda status: responses.append(status)
        handler.send_header = lambda *args: None
        handler.end_headers = lambda: None
        with patch.object(MODULE.frr, 'compile_frr_config', return_value='compiled') as compile_config:
            with patch.object(MODULE.frr, 'validate_with_vtysh', return_value='applied') as apply_config:
                with patch.object(state, 'audit'):
                    handler.do_POST()
        compile_config.assert_called_once()
        apply_config.assert_called_once_with(
            'compiled', apply=True, backup_dir=state.backup_dir,
            config_path=state.config_path,
        )
        self.assertEqual(responses, [200])
        self.assertIn(b'"runtime_adjacency_verified": false', handler.wfile.getvalue())
        self.assertIn(b'"request_nonce": "' + b'R' * 43 + b'"', handler.wfile.getvalue())
        self.assertIn(b'"gateway_instance_id": "' + state.instance_id.encode() + b'"', handler.wfile.getvalue())

    def test_status_endpoint_rejects_missing_request_binding_nonce(self):
        fingerprint = hashlib.sha256(b'owner-cert-fixture').hexdigest()
        state = MODULE.AgentState(
            frozenset({fingerprint}), Path('/tmp/frr.conf'), Path('/tmp/frr-backups'),
            Path('/tmp/king-gateway-audit.jsonl'),
        )
        handler_type = MODULE.make_handler(state)
        handler = handler_type.__new__(handler_type)
        class Connection:
            def getpeercert(self, binary_form=False):
                return b'owner-cert-fixture' if binary_form else None
        handler.connection = Connection()
        handler.headers = Message()
        handler.wfile = io.BytesIO()
        handler.path = '/v1/status'
        responses = []
        handler.send_response = lambda status: responses.append(status)
        handler.send_header = lambda *args: None
        handler.end_headers = lambda: None
        handler.do_GET()
        self.assertEqual(responses, [400])
        self.assertIn(b'malformed request binding nonce', handler.wfile.getvalue())

    def test_tunnel_traffic_evidence_requires_successful_probe_and_bidirectional_counters(self):
        with (
            patch.object(MODULE.shutil, 'which', return_value='/usr/bin/ping'),
            patch.object(MODULE, '_read_interface_counters', side_effect=[(100, 200), (160, 280)]),
            patch.object(MODULE.subprocess, 'run', return_value=subprocess.CompletedProcess(
                ['ping'], 0, stdout='3 packets transmitted, 3 received', stderr='',
            )) as run_probe,
        ):
            evidence = MODULE._probe_tunnel_traffic('tun0', '198.51.100.10')
        self.assertTrue(evidence['verified'])
        self.assertEqual(evidence['tx_bytes_delta'], 60)
        self.assertEqual(evidence['rx_bytes_delta'], 80)
        self.assertEqual(run_probe.call_args.args[0][-1], '198.51.100.10')

    def test_tunnel_traffic_evidence_rejects_failed_probe_or_one_way_counter(self):
        with (
            patch.object(MODULE.shutil, 'which', return_value='/usr/bin/ping'),
            patch.object(MODULE, '_read_interface_counters', side_effect=[(100, 200), (160, 200)]),
            patch.object(MODULE.subprocess, 'run', return_value=subprocess.CompletedProcess(
                ['ping'], 1, stdout='', stderr='',
            )),
        ):
            evidence = MODULE._probe_tunnel_traffic('tun0', '198.51.100.10')
        self.assertFalse(evidence['verified'])
        self.assertFalse(MODULE._probe_tunnel_traffic('tun0', '127.0.0.1')['verified'])
        self.assertFalse(MODULE._probe_tunnel_traffic('../tun0', '198.51.100.10')['verified'])

    def test_runtime_evidence_accepts_frr_ospf_neighbor_state_field_names(self):
        evidence = MODULE._runtime_adjacency_evidence({
            'bfd_json': {'available': True, 'returncode': 0,
                         'output': '[{"peer":"192.0.2.2","state":"Up"}]'},
            'bgp_summary_json': {'available': True, 'returncode': 0, 'output': '{"peers":{}}'},
            'ospf_v2_json': {'available': True, 'returncode': 0,
                             'output': '{"neighbors":{"192.0.2.2":{"nbrState":"Full"}}}'},
            'ospf_v3_json': {'available': True, 'returncode': 0,
                             'output': '{"neighbors":{"2001:db8::2":{"state":"Full"}}}'},
        })
        self.assertTrue(evidence['runtime_adjacency_verified'])
        self.assertEqual(evidence['ospf_v2_full_neighbors'], 1)
        self.assertEqual(evidence['ospf_v3_full_neighbors'], 1)
        self.assertEqual(evidence['matched_peer_addresses'], ['192.0.2.2'])

    def test_runtime_evidence_requires_all_bfd_sessions_up_and_a_routing_adjacency(self):
        evidence = MODULE._runtime_adjacency_evidence({
            'bfd_json': {'available': True, 'returncode': 0,
                         'output': '[{"peer":"192.0.2.2","status":"up"}]'},
            'bgp_summary_json': {'available': True, 'returncode': 0,
                                 'output': '{"peers":{"192.0.2.2":{"state":"Established"}}}'},
            'ospf_v2_json': {'available': True, 'returncode': 0, 'output': '{}'},
            'ospf_v3_json': {'available': True, 'returncode': 0, 'output': '{}'},
        })
        self.assertTrue(evidence['runtime_adjacency_verified'])
        self.assertEqual(evidence['bfd_sessions_up'], 1)
        self.assertEqual(evidence['bgp_established_peers'], 1)
        self.assertFalse(evidence['tunnel_traffic_verified'])

    def test_runtime_evidence_reports_protocol_specific_bfd_correlations(self):
        evidence = MODULE._runtime_adjacency_evidence({
            'bfd_json': {'available': True, 'returncode': 0,
                         'output': '[{"peer":"192.0.2.2","status":"up"},'
                                   '{"peer":"2001:db8::2","status":"up"}]'},
            'bgp_summary_json': {'available': True, 'returncode': 0,
                                 'output': '{"peers":{"192.0.2.2":{"state":"Established"}}}'},
            'ospf_v2_json': {'available': True, 'returncode': 0,
                             'output': '{"neighbors":{"192.0.2.9":{"nbrState":"Full"}}}'},
            'ospf_v3_json': {'available': True, 'returncode': 0,
                             'output': '{"neighbors":{"2001:db8::2":{"state":"Full"}}}'},
        })
        self.assertTrue(evidence['runtime_adjacency_verified'])
        self.assertTrue(evidence['bgp_adjacency_verified'])
        self.assertTrue(evidence['ospf_v2_adjacency_verified'])
        self.assertTrue(evidence['ospf_v3_adjacency_verified'])
        self.assertFalse(evidence['ospf_v2_bfd_adjacency_verified'])
        self.assertEqual(evidence['bgp_matched_peer_addresses'], ['192.0.2.2'])
        self.assertEqual(evidence['ospf_v2_bfd_peer_matches'], 0)
        self.assertEqual(evidence['ospf_v3_matched_peer_addresses'], ['2001:db8::2'])

    def test_runtime_evidence_keeps_bfd_correlation_separate_from_bgp_adjacency(self):
        status = {
            'bfd_json': {'available': True, 'returncode': 0,
                         'output': '[{"peer":"192.0.2.9","status":"up"}]'},
            'bgp_summary_json': {'available': True, 'returncode': 0,
                                 'output': '{"peers":{"192.0.2.2":{"state":"Established"}}}'},
            'ospf_v2_json': {'available': True, 'returncode': 0, 'output': '{}'},
            'ospf_v3_json': {'available': True, 'returncode': 0, 'output': '{}'},
        }
        evidence = MODULE._runtime_adjacency_evidence(status)
        self.assertTrue(evidence['runtime_adjacency_verified'])
        self.assertTrue(evidence['bgp_adjacency_verified'])
        self.assertFalse(evidence['bgp_bfd_adjacency_verified'])
        self.assertEqual(evidence['bfd_routing_peer_matches'], 0)
        self.assertEqual(evidence['routing_peer_addresses'], ['192.0.2.2'])

    def test_runtime_evidence_verifies_ospf_without_configured_bfd(self):
        evidence = MODULE._runtime_adjacency_evidence({
            'bfd_json': {'available': True, 'returncode': 0, 'output': '[]'},
            'bgp_summary_json': {'available': True, 'returncode': 0, 'output': '{"peers":{}}'},
            'ospf_v2_json': {'available': True, 'returncode': 0,
                             'output': '{"neighbors":{"192.0.2.3":{"nbrState":"Full"}}}'},
            'ospf_v3_json': {'available': True, 'returncode': 0, 'output': '{}'},
        })
        self.assertTrue(evidence['runtime_adjacency_verified'])
        self.assertTrue(evidence['ospf_v2_adjacency_verified'])
        self.assertFalse(evidence['ospf_v2_bfd_adjacency_verified'])
        self.assertEqual(evidence['routing_peer_addresses'], ['192.0.2.3'])

    def test_runtime_evidence_matches_up_bfd_even_when_an_unrelated_peer_is_down(self):
        status = {
            'bfd_json': {'available': True, 'returncode': 0,
                         'output': '[{"peer":"192.0.2.2","status":"up"},'
                                   '{"peer":"192.0.2.9","status":"down"}]'},
            'bgp_summary_json': {'available': True, 'returncode': 0,
                                 'output': '{"peers":{"192.0.2.2":{"state":"Established"}}}'},
            'ospf_v2_json': {'available': True, 'returncode': 0, 'output': '{}'},
            'ospf_v3_json': {'available': True, 'returncode': 0, 'output': '{}'},
        }
        evidence = MODULE._runtime_adjacency_evidence(status)
        self.assertTrue(evidence['runtime_adjacency_verified'])
        self.assertEqual(evidence['bfd_routing_peer_matches'], 1)

    def test_runtime_evidence_accepts_protocol_adjacency_without_bfd_peer_mapping(self):
        status = {
            'bfd_json': {'available': True, 'returncode': 0,
                         'output': '[{"status":"up"},{"status":"down"}]'},
            'bgp_summary_json': {'available': True, 'returncode': 0,
                                 'output': '{"peers":{"192.0.2.2":{"state":"Established"}}}'},
            'ospf_v2_json': {'available': True, 'returncode': 0, 'output': '{}'},
            'ospf_v3_json': {'available': True, 'returncode': 0, 'output': '{}'},
        }
        evidence = MODULE._runtime_adjacency_evidence(status)
        self.assertTrue(evidence['runtime_adjacency_verified'])
        self.assertTrue(evidence['bgp_adjacency_verified'])
        self.assertFalse(evidence['bgp_bfd_adjacency_verified'])
        status['bfd_json']['output'] = '[]'
        evidence = MODULE._runtime_adjacency_evidence(status)
        self.assertTrue(evidence['runtime_adjacency_verified'])
        self.assertTrue(evidence['bgp_adjacency_verified'])

    def test_tunnel_traffic_evidence_rejects_partial_ping_replies_even_with_byte_deltas(self):
        with (
            patch.object(MODULE.shutil, 'which', return_value='/usr/bin/ping'),
            patch.object(MODULE, '_read_interface_counters', side_effect=[(100, 200), (160, 280)]),
            patch.object(MODULE.subprocess, 'run', return_value=subprocess.CompletedProcess(
                ['ping'], 0, stdout='3 packets transmitted, 2 received, 33% packet loss',
                stderr='',
            )),
        ):
            evidence = MODULE._probe_tunnel_traffic('tun0', '198.51.100.10')
        self.assertFalse(evidence['verified'])
        self.assertFalse(evidence['probe_success'])

    def test_tunnel_traffic_evidence_rejects_unparseable_ping_summary(self):
        with (
            patch.object(MODULE.shutil, 'which', return_value='/usr/bin/ping'),
            patch.object(MODULE, '_read_interface_counters', side_effect=[(100, 200), (160, 280)]),
            patch.object(MODULE.subprocess, 'run', return_value=subprocess.CompletedProcess(
                ['ping'], 0, stdout='unexpected ping output', stderr='',
            )),
        ):
            evidence = MODULE._probe_tunnel_traffic('tun0', '198.51.100.10')
        self.assertFalse(evidence['verified'])

    def test_ipv6_loopback_uses_ipv6_http_server(self):
        import socket
        server_class = MODULE.http_server_class('::1')
        self.assertEqual(server_class.address_family, socket.AF_INET6)

    def test_remote_bind_is_opt_in(self):
        import argparse
        args = argparse.Namespace(
            host='0.0.0.0', allow_remote=False, owner_fingerprints='aa' * 32,
            ca='/missing/ca', cert='/missing/cert', key='/missing/key',
            config_path='/etc/frr/frr.conf', backup_dir='/tmp/backup',
            audit_log='/tmp/audit', port=9443,
        )
        with self.assertRaisesRegex(ValueError, 'allow-remote'):
            MODULE.serve(args)


if __name__ == '__main__':
    unittest.main()
