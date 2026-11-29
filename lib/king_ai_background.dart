import 'dart:async';
import 'dart:ui';

import 'package:flutter/widgets.dart';
import 'package:workmanager/workmanager.dart';

import 'king_local_ai.dart';
import 'king_ai_autonomy_policy.dart';
import 'king_ai_owner_auth.dart';
import 'prefs_store.dart';

const String _taskName = 'kingAiCiRepair';
const String _uniqueName = 'king-ai-ci-repair-periodic';
const String _initialUniqueName = 'king-ai-ci-repair-initial';
const String _tag = 'king-ai-ci-repair';

const String _researchTaskName = 'kingAiIranNetworkResearch';
const String _researchUniqueName = 'king-ai-iran-network-research-periodic';
const String _researchInitialName = 'king-ai-iran-network-research-initial';
const String _researchTag = 'king-ai-iran-network-research';

const String _auditTaskName = 'kingAiIranNetworkAudit';
const String _auditUniqueName = 'king-ai-iran-network-audit-periodic';
const String _auditInitialName = 'king-ai-iran-network-audit-initial';
const String _auditTag = 'king-ai-iran-network-audit';
const String _vpnCriticalActivityKey = 'king_ai_vpn_critical_activity_v1';

/// A missing/corrupt latch is treated as critical so a worker never assumes
/// the VPN is idle merely because the app process was restarted.
Future<bool> _vpnCriticalActivity() async {
  try {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getBool(_vpnCriticalActivityKey) ?? true;
  } catch (_) {
    return true;
  }
}

const String _researchQuery =
    'Iran mobile internet domestic routing national network DNS IPv4 IPv6 '
    'Android VPNService network changes DoH TLS SNI Xray V2Ray sing-box '
    'Cloudflare tunnel DNS security Flutter Dart performance official docs';

/// WorkManager entry point. The model is loaded only from a foreground-verified
/// local file; this worker never downloads the 1.1 GB model in the background.
@pragma('vm:entry-point')
void kingAiBackgroundDispatcher() {
  Workmanager().executeTask((task, inputData) async {
    WidgetsFlutterBinding.ensureInitialized();
    DartPluginRegistrant.ensureInitialized();
    if (task != _taskName &&
        task != _researchTaskName &&
        task != _auditTaskName) return true;

    final ai = KingLocalAi.instance;
    try {
      // VPN connectivity/recovery always wins over autonomous AI work.
      if (await _vpnCriticalActivity()) return true;
      if (task == _researchTaskName) {
        // Passive, bounded research. Only allowlisted official sources are
        // retained by researchGoogle; this never edits code or needs a token.
        if (await _vpnCriticalActivity()) return true;
        await ai.researchGoogle(
          _researchQuery,
          maxResults: kingAiBackgroundResearchMaxResults,
        )
            .timeout(const Duration(seconds: 55));
        return true;
      }
      if (task == _auditTaskName) {
        // Re-check the persisted owner opt-in inside the worker itself. A
        // scheduled/stale task must never create source proposals after the
        // owner has disabled autonomous maintenance.
        if (!await ai.isBackgroundAutoDiscoveryEnabled()) return true;
        if (!await ai.hasGitHubToken()) return true;
        if (await _vpnCriticalActivity()) return true;
        final loaded = await ai.loadInstalledModelForBackground();
        if (!loaded) return true;
        if (await _vpnCriticalActivity()) return true;
        await ai.createAutonomousMaintenanceProposal(
          owner: 'cafeeteriaa',
          repository: 'King-vpn',
        );
        return true;
      }
      if (!await ai.hasGitHubToken()) {
        await Workmanager().cancelByTag(_tag);
        await ai.clearBackgroundRepairPullNumber();
        await ai.setBackgroundAutoDiscovery(false);
        return true;
      }

      final autoDiscovery = await ai.isBackgroundAutoDiscoveryEnabled();
      var pullNumber = await ai.getBackgroundRepairPullNumber();
      if (pullNumber == null && autoDiscovery) {
        pullNumber = await ai.findOpenPullRequestWithCiFailures(
          owner: 'cafeeteriaa',
          repository: 'King-vpn',
          maxPullRequests: 10,
        );
        if (pullNumber != null) {
          await ai.setBackgroundRepairPullNumber(pullNumber);
        }
      }
      if (pullNumber == null) return true;

      final report = await ai.inspectPullRequestCi(
        owner: 'cafeeteriaa',
        repository: 'King-vpn',
        pullNumber: pullNumber,
      );
      if (report['state'] != 'open') {
        final parentBranch = report['baseBranch']?.toString() ?? 'main';
        final parentPull = await ai.findOpenPullRequestForHeadBranch(
          owner: 'cafeeteriaa',
          repository: 'King-vpn',
          branch: parentBranch,
        );
        if (parentPull != null) {
          // A child repair PR was merged/closed. Resume monitoring its parent.
          await ai.setBackgroundRepairPullNumber(parentPull);
          return true;
        }
        await ai.clearBackgroundRepairPullNumber();
        if (!autoDiscovery) {
          await Workmanager().cancelByTag(_tag);
          return true;
        }
        return true;
      }
      if (report['hasFailures'] != true) return true;

      if (await _vpnCriticalActivity()) return true;
      final loaded = await ai.loadInstalledModelForBackground();
      if (!loaded) {
        // No silent model download and no repeated 15-minute wakeups when the
        // installed model is missing or fails integrity verification. Stop the
        // schedule; the owner can reinstall/verify the model and re-enable it.
        await Workmanager().cancelByTag(_tag);
        await ai.clearBackgroundRepairPullNumber();
        await ai.setBackgroundAutoDiscovery(false);
        return true;
      }

      if (await _vpnCriticalActivity()) return true;
      final result = await ai.repairFromFailedCiAutonomous(
        owner: 'cafeeteriaa',
        repository: 'King-vpn',
        pullNumber: pullNumber,
      );
      final status = result['status']?.toString();
      if (status == 'repair_limit_reached' ||
          status == 'duplicate_patch_blocked') {
        // Stop rather than waking the device every 15 minutes when this root
        // cannot make safe progress without new evidence or human intervention.
        await Workmanager().cancelByTag(_tag);
        await ai.clearBackgroundRepairPullNumber();
        return true;
      }
      final url = result['url'];
      if (url is String) {
        final nextPull = int.tryParse(Uri.parse(url).pathSegments.last);
        if (nextPull != null && nextPull > 0) {
          await ai.setBackgroundRepairPullNumber(nextPull);
        }
      }
      return true;
    } catch (_) {
      // WorkManager applies its own retry policy; the app's repair engine also
      // enforces per-root exponential cooldown and duplicate-patch protection.
      return false;
    } finally {
      await ai.dispose();
    }
  });
}

class KingAiBackgroundSupervisor {
  KingAiBackgroundSupervisor._();

  // Tracks only a state successfully flushed by this foreground isolate.
  // It avoids repeated synchronous disk writes for every server start attempt.
  static bool? _lastPersistedVpnCriticalState;
  static bool? _lastSchedulingPauseState;
  static Future<void> _gateTransition = Future<void>.value();

  /// Serializes competing status callbacks and connect/disconnect commands.
  /// This prevents an older idle-resume operation from scheduling work after a
  /// newer VPN-start operation has already cancelled it.
  static Future<void> setVpnCriticalActivity(bool active) {
    final previous = _gateTransition;
    final next = Completer<void>();
    _gateTransition = next.future;
    return () async {
      try {
        try {
          await previous;
        } catch (_) {
          // A failed prior transition must not permanently block later state.
        }
        await _applyVpnCriticalActivity(active);
      } finally {
        next.complete();
      }
    }();
  }

  static Future<void> _applyVpnCriticalActivity(bool active) async {
    try {
      final prefs = await SharedPreferences.getInstance();
      final alreadyPersisted =
          _lastPersistedVpnCriticalState == active &&
          prefs.getBool(_vpnCriticalActivityKey) == active;
      if (!alreadyPersisted) {
        await prefs.setBool(_vpnCriticalActivityKey, active);
        await prefs.flushStrict();
        _lastPersistedVpnCriticalState = active;
      }
    } catch (_) {
      // Attempt every cancellation independently; one plugin failure must not
      // prevent the remaining scheduled AI jobs from being cancelled.
      await _cancelScheduledAiWork();
      rethrow;
    }

    if (_lastSchedulingPauseState == active) return;
    if (active) {
      final cancelled = await _cancelScheduledAiWork();
      _lastSchedulingPauseState = cancelled ? true : null;
    } else {
      await _resumeScheduledAiWork();
      _lastSchedulingPauseState = false;
    }
  }

  /// Cancels pending and running WorkManager jobs best-effort. The durable
  /// latch remains the worker-side guard if Android rejects cancellation.
  static Future<bool> _cancelScheduledAiWork() async {
    var allCancelled = true;
    for (final tag in const <String>[_researchTag, _auditTag, _tag]) {
      try {
        await Workmanager().cancelByTag(tag);
      } catch (_) {
        allCancelled = false;
      }
    }
    return allCancelled;
  }

  /// Restores only jobs previously enabled by the owner, plus passive research.
  /// A VPN-active or unknown state never schedules AI work.
  static Future<void> _resumeScheduledAiWork() async {
    if (await _vpnCriticalActivity()) return;
    await _scheduleOfficialResearch();
    final ai = KingLocalAi.instance;
    if (!await ai.hasGitHubToken()) return;
    if (await ai.isBackgroundAutoDiscoveryEnabled()) {
      await _scheduleSupervisor();
      await _scheduleAutonomousAudit();
      return;
    }
    final pullNumber = await ai.getBackgroundRepairPullNumber();
    if (pullNumber != null) await _scheduleSupervisor();
  }

  static Future<bool> isVpnCriticalActivity() => _vpnCriticalActivity();

  static void _requireOwnerSession() {
    if (!KingAiOwnerAuth.instance.hasActiveSession) {
      throw StateError('Owner authentication is required to manage background repair.');
    }
  }

  static Future<void> initialize() async {
    // First-run and migration default is fail-closed until the VPN service
    // reports a trustworthy DISCONNECTED state from the foreground app.
    final prefs = await SharedPreferences.getInstance();
    if (!prefs.containsKey(_vpnCriticalActivityKey)) {
      await prefs.setBool(_vpnCriticalActivityKey, true);
      await prefs.flushStrict();
    }
    await Workmanager().initialize(kingAiBackgroundDispatcher);
    if (await _vpnCriticalActivity()) {
      final cancelled = await _cancelScheduledAiWork();
      _lastSchedulingPauseState = cancelled ? true : null;
      return;
    }
    await _resumeScheduledAiWork();
    _lastSchedulingPauseState = false;
  }

  /// Research runs automatically without an owner session because it is
  /// read-only and stores only short excerpts from the official-source
  /// allowlist. Android may defer this best-effort background work.
  static Future<void> _scheduleOfficialResearch() async {
    if (await _vpnCriticalActivity()) return;
    final constraints = Constraints(
      networkType: NetworkType.connected,
      requiresBatteryNotLow: true,
    );
    await Workmanager().registerPeriodicTask(
      _researchUniqueName,
      _researchTaskName,
      frequency: kingAiOfficialResearchInterval,
      constraints: constraints,
      existingWorkPolicy: ExistingPeriodicWorkPolicy.keep,
      tag: _researchTag,
    );
    await Workmanager().registerOneOffTask(
      _researchInitialName,
      _researchTaskName,
      initialDelay: Duration.zero,
      constraints: constraints,
      existingWorkPolicy: ExistingWorkPolicy.keep,
      backoffPolicy: BackoffPolicy.exponential,
      backoffPolicyDelay: const Duration(minutes: 30),
      tag: _researchTag,
    );
  }

  /// Android WorkManager periodic work is best-effort, not an exact timer.
  /// Schedule a one-shot first pass as well, so enabling the supervisor does
  /// not leave the first check waiting for the next periodic maintenance window.
  /// The periodic task remains the low-frequency recovery/safety net.
  static Future<void> _scheduleSupervisor() async {
    if (await _vpnCriticalActivity()) return;
    final constraints = Constraints(
      networkType: NetworkType.connected,
      requiresBatteryNotLow: true,
    );
    await Workmanager().registerPeriodicTask(
      _uniqueName,
      _taskName,
      frequency: const Duration(minutes: 15),
      constraints: constraints,
      tag: _tag,
    );
    await Workmanager().registerOneOffTask(
      _initialUniqueName,
      _taskName,
      initialDelay: Duration.zero,
      constraints: constraints,
      existingWorkPolicy: ExistingWorkPolicy.keep,
      backoffPolicy: BackoffPolicy.exponential,
      backoffPolicyDelay: const Duration(minutes: 1),
      tag: _tag,
    );
  }

  static Future<void> enable(int pullNumber) async {
    _requireOwnerSession();
    if (pullNumber < 1) throw ArgumentError.value(pullNumber, 'pullNumber');
    await KingLocalAi.instance.setBackgroundAutoDiscovery(false);
    await KingLocalAi.instance.setBackgroundRepairPullNumber(pullNumber);
    await _scheduleSupervisor();
  }

  /// A daily source audit is deliberately low frequency and resource-bounded.
  static Future<void> _scheduleAutonomousAudit() async {
    if (await _vpnCriticalActivity()) return;
    final constraints = Constraints(
      networkType: NetworkType.connected,
      requiresBatteryNotLow: true,
    );
    await Workmanager().registerPeriodicTask(
      _auditUniqueName,
      _auditTaskName,
      frequency: const Duration(hours: 24),
      constraints: constraints,
      existingWorkPolicy: ExistingPeriodicWorkPolicy.keep,
      tag: _auditTag,
    );
    await Workmanager().registerOneOffTask(
      _auditInitialName,
      _auditTaskName,
      initialDelay: Duration.zero,
      constraints: constraints,
      existingWorkPolicy: ExistingWorkPolicy.keep,
      backoffPolicy: BackoffPolicy.exponential,
      backoffPolicyDelay: const Duration(minutes: 30),
      tag: _auditTag,
    );
  }

  /// One-time owner opt-in starts the continuous maintenance loop. It
  /// researches official network guidance automatically and creates isolated
  /// CI-repair PRs when evidence supports a fix. It never merges or publishes.
  static Future<void> enableAutonomousMaintenance() async {
    _requireOwnerSession();
    if (!await KingLocalAi.instance.hasGitHubToken() ||
        !KingLocalAi.instance.isLoaded) {
      throw StateError('GitHub token and the verified local model must be ready first.');
    }
    await KingLocalAi.instance.setBackgroundAutoDiscovery(true);
    await KingLocalAi.instance.clearBackgroundRepairPullNumber();
    await _scheduleSupervisor();
    await _scheduleAutonomousAudit();
  }

  /// Backwards-compatible name for the owner console.
  static Future<void> enableAutomaticDiscovery() =>
      enableAutonomousMaintenance();

  static Future<void> disable() async {
    _requireOwnerSession();
    await Workmanager().cancelByTag(_tag);
    await Workmanager().cancelByTag(_auditTag);
    await KingLocalAi.instance.clearBackgroundRepairPullNumber();
    await KingLocalAi.instance.setBackgroundAutoDiscovery(false);
  }
}
