import importlib.util
import unittest
import sys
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
        self.assertTrue(guard.accept(str(now), 'D' * 24, now=now))
        self.assertLessEqual(len(guard._seen), 2)

    def test_status_collects_real_read_only_protocol_commands(self):
        calls = []
        def fake_run(command, **kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(command, 0, stdout='fixture-output', stderr='')
        with patch.object(MODULE.shutil, 'which', side_effect=lambda name: '/usr/bin/' + name), \
             patch.object(MODULE.subprocess, 'run', side_effect=fake_run):
            status = MODULE.collect_frr_status()
        self.assertEqual(set(status), {'service', 'bgp', 'ospf_v2', 'ospf_v3', 'bfd', 'ipv4_rib', 'ipv6_rib'})
        self.assertTrue(all(item['returncode'] == 0 for item in status.values()))
        self.assertIn(['/usr/bin/vtysh', '-c', 'show bgp summary'], calls)
        self.assertIn(['/usr/bin/vtysh', '-c', 'show ip ospf neighbor'], calls)
        self.assertIn(['/usr/bin/vtysh', '-c', 'show ipv6 ospf6 neighbor'], calls)
        self.assertIn(['/usr/bin/vtysh', '-c', 'show bfd peers'], calls)
        self.assertNotIn('apply', ' '.join(' '.join(call) for call in calls))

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
