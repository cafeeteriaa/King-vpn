import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class KingAiVpnPriorityTests(unittest.TestCase):
    def test_background_worker_fails_closed_and_checks_vpn_priority(self):
        source = (ROOT / 'lib' / 'king_ai_background.dart').read_text(encoding='utf-8')
        self.assertIn("import 'prefs_store.dart';", source)
        self.assertIn("_vpnCriticalActivityKey = 'king_ai_vpn_critical_activity_v1'", source)
        self.assertIn("return prefs.getBool(_vpnCriticalActivityKey) ?? true;", source)
        worker = source[source.index('void kingAiBackgroundDispatcher()'):source.index('class KingAiBackgroundSupervisor')]
        self.assertLess(worker.index('if (await _vpnCriticalActivity()) return true;'), worker.index('if (task == _researchTaskName)'))
        self.assertIn('if (await _vpnCriticalActivity()) return true;\n      final loaded = await ai.loadInstalledModelForBackground();', worker)
        self.assertIn('if (await _vpnCriticalActivity()) return true;\n      final result = await ai.repairFromFailedCiAutonomous(', worker)

    def test_vpn_lifecycle_sets_and_clears_the_durable_pause_latch(self):
        main = (ROOT / 'lib' / 'main.dart').read_text(encoding='utf-8')
        self.assertIn("st.state != 'DISCONNECTED' || wantVpn || switching", main)
        start = main[main.index('Future<bool> _startLocked('):main.index('Future<bool> _startImpl(', main.index('Future<bool> _startLocked('))]
        self.assertIn('await KingAiBackgroundSupervisor.setVpnCriticalActivity(true);', start)
        disconnect = main[main.index('Future<void> disconnect({bool keepPilot = false})'):]
        self.assertIn("lastState == 'CONNECTED'", disconnect)
        self.assertIn('await KingAiBackgroundSupervisor.setVpnCriticalActivity(', disconnect)

    def test_background_gate_write_failure_cancels_ai_jobs(self):
        source = (ROOT / 'lib' / 'king_ai_background.dart').read_text(encoding='utf-8')
        method = source[source.index('static Future<void> setVpnCriticalActivity'):source.index('static Future<bool> isVpnCriticalActivity')]
        for tag in ('_researchTag', '_auditTag', '_tag'):
            self.assertIn(tag, method)
        self.assertIn('cancelByTag(tag)', method)
        self.assertIn('await prefs.flushStrict();', method)
    def test_live_status_ticks_do_not_flush_the_vpn_latch_repeatedly(self):
        main = (ROOT / 'lib' / 'main.dart').read_text(encoding='utf-8')
        self.assertIn('final stateChanged = st.state != lastState;', main)
        start = main.index('final stateChanged = st.state != lastState;')
        end = main.index('lastState = st.state;', start)
        self.assertIn('if (stateChanged)', main[start:end])
        status = main[end:main.index('try {', end)]
        self.assertIn('if (stateChanged)', status)
        self.assertIn('setVpnCriticalActivity(', status)

    def test_critical_latch_uses_a_strict_flush_that_propagates_io_failures(self):
        prefs = (ROOT / 'lib' / 'prefs_store.dart').read_text(encoding='utf-8')
        background = (ROOT / 'lib' / 'king_ai_background.dart').read_text(encoding='utf-8')
        strict = prefs[prefs.index('Future<void> flushStrict()'):prefs.index('bool containsKey', prefs.index('Future<void> flushStrict()'))]
        self.assertIn('_writeAll(rethrowErrors: true);', strict)
        self.assertIn('if (rethrowErrors) rethrow;', prefs)
        self.assertIn('await prefs.flushStrict();', background)
        self.assertNotIn('await prefs.flush();', background)

    def test_vpn_latch_flush_is_idempotent_after_a_confirmed_write(self):
        source = (ROOT / 'lib' / 'king_ai_background.dart').read_text(encoding='utf-8')
        method = source[source.index('static Future<void> setVpnCriticalActivity'):source.index('static Future<bool> isVpnCriticalActivity')]
        self.assertIn('static bool? _lastPersistedVpnCriticalState;', source)
        self.assertIn('_lastPersistedVpnCriticalState == active', method)
        self.assertIn('prefs.getBool(_vpnCriticalActivityKey) == active', method)
        self.assertLess(method.index('await prefs.flushStrict();'), method.index('_lastPersistedVpnCriticalState = active;'))

    def test_persistence_failure_attempts_each_workmanager_tag_independently(self):
        source = (ROOT / 'lib' / 'king_ai_background.dart').read_text(encoding='utf-8')
        method = source[source.index('static Future<void> setVpnCriticalActivity'):source.index('static Future<bool> isVpnCriticalActivity')]
        self.assertIn('for (final tag in const <String>[_researchTag, _auditTag, _tag])', method)
        self.assertIn('await _cancelScheduledAiWork();', method)
        cancel = source[source.index('static Future<bool> _cancelScheduledAiWork'):source.index('static Future<void> _resumeScheduledAiWork')]
        self.assertIn('await Workmanager().cancelByTag(tag);', cancel)
        self.assertIn('} catch (_) {\n        allCancelled = false;', cancel)

    def test_vpn_activation_cancels_work_and_disconnect_resumes_only_opted_in_jobs(self):
        source = (ROOT / 'lib' / 'king_ai_background.dart').read_text(encoding='utf-8')
        method = source[source.index('static Future<void> setVpnCriticalActivity'):source.index('static Future<bool> _cancelScheduledAiWork')]
        self.assertIn('if (active)', method)
        self.assertIn('await _cancelScheduledAiWork()', method)
        self.assertIn('await _resumeScheduledAiWork()', method)
        cancel = source[source.index('static Future<bool> _cancelScheduledAiWork'):source.index('static Future<void> _resumeScheduledAiWork')]
        for tag in ('_researchTag', '_auditTag', '_tag'):
            self.assertIn(tag, cancel)
        resume = source[source.index('static Future<void> _resumeScheduledAiWork'):source.index('static void _requireOwnerSession')]
        self.assertIn('await ai.isBackgroundAutoDiscoveryEnabled()', resume)
        self.assertIn('await ai.getBackgroundRepairPullNumber()', resume)
        self.assertIn('if (await _vpnCriticalActivity()) return;', resume)
        for signature in ('_scheduleOfficialResearch', '_scheduleSupervisor', '_scheduleAutonomousAudit'):
            start = source.index('static Future<void> ' + signature)
            self.assertIn('if (await _vpnCriticalActivity()) return;', source[start:start+220])

    def test_vpn_latch_transitions_are_serialized_across_status_and_command_paths(self):
        source = (ROOT / 'lib' / 'king_ai_background.dart').read_text(encoding='utf-8')
        self.assertIn("import 'dart:async';", source)
        self.assertIn('static Future<void> _gateTransition = Future<void>.value();', source)
        wrapper = source[source.index('static Future<void> setVpnCriticalActivity'):source.index('static Future<void> _applyVpnCriticalActivity')]
        self.assertIn('final previous = _gateTransition;', wrapper)
        self.assertIn('await previous;', wrapper)
        self.assertIn('await _applyVpnCriticalActivity(active);', wrapper)
        self.assertIn('next.complete();', wrapper)
