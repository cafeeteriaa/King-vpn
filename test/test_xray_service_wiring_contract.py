"""Xray listener/controller setup failures must stop before TUN/core startup."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVICE = (ROOT / "android_src/KingVpnService.java").read_text(encoding="utf-8")
ADAPTER = (ROOT / "android_src/KingXrayCoreAdapter.java").read_text(encoding="utf-8")


class XrayServiceWiringContractTest(unittest.TestCase):
    def test_release_retry_attempt_counter_is_saturating(self):
        retry = (ROOT / "android_src/KingTunReleaseRetry.java").read_text(encoding="utf-8")
        self.assertIn("if (lockAcquired && attempts < Integer.MAX_VALUE) attempts++;", retry)

    def test_failover_diagnostics_remain_bounded_without_limiting_attempts(self):
        connect = SERVICE[SERVICE.index("private boolean connectFrom(int first)"):
                          SERVICE.index("private boolean bringUpWithTimeout")]
        self.assertIn("for (int k = 0; k < n; k++)", connect)
        self.assertIn("failureCount++;", connect)
        self.assertIn("firstFailure", connect)
        self.assertIn("lastFailure", connect)
        self.assertNotIn("StringBuilder failureChain", connect)

    def test_all_distinct_backup_targets_are_retained(self):
        self.assertNotIn("MAX_BACKUPS", SERVICE)
        self.assertIn("for (int i = 0; i < arr.length(); i++)", SERVICE)
        self.assertIn("JSONObject o = arr.optJSONObject(i);", SERVICE)
        self.assertIn("skipping malformed backup entry at index", SERVICE)
        parse = SERVICE[SERVICE.index("private static List<Srv> parseBackups"):
                        SERVICE.index("@Override", SERVICE.index("private static List<Srv> parseBackups"))]
        self.assertNotIn("arr.getJSONObject(i)", parse)
        self.assertIn("java.util.Set<String> seenTargets = new java.util.HashSet<>();", SERVICE)
        self.assertIn("if (seenTargets.add(targetKey)) servers.add(b);", SERVICE)

    def test_saved_failover_restore_skips_corrupt_entries_without_partial_state(self):
        start = SERVICE.index("private boolean loadState()")
        end = SERVICE.index("private void clearState()", start)
        restore = SERVICE[start:end]
        self.assertIn("JSONObject o = arr.optJSONObject(i);", restore)
        self.assertIn("skipping malformed saved server at index", restore)
        self.assertIn("skipping saved server without config at index", restore)
        self.assertIn("List<Srv> restored = new ArrayList<>();", restore)
        self.assertIn("servers.addAll(restored);", restore)
        self.assertNotIn("arr.getJSONObject(i)", restore)
        self.assertIn('int savedIndex = sp.getInt("idx", 0);', restore)
        self.assertIn('boolean restoredNationalMode = sp.getBoolean("national", false);', restore)
        commit_clear = restore.index("servers.clear();", restore.index("int savedIndex ="))
        self.assertLess(restore.index("int savedIndex ="), commit_clear)
        self.assertLess(restore.index("boolean restoredNationalMode ="), commit_clear)
        self.assertLess(commit_clear, restore.index("servers.addAll(restored);"))
        self.assertLess(restore.index("if (restored.isEmpty())"), restore.index("servers.addAll(restored);"))

    def test_destroy_restores_release_scheduler_for_an_owned_tun(self):
        destroy = SERVICE[SERVICE.index("public void onDestroy()"):
                          SERVICE.index("private static String orEmpty")]
        self.assertIn("ensureTunReleaseScheduler();", destroy)
        self.assertLess(destroy.index("ensureTunReleaseScheduler();"),
                        destroy.index("serviceDestroyed = true;"))
        helper = SERVICE[SERVICE.index("private void ensureTunReleaseScheduler()"):
                         SERVICE.index("private static String orEmpty")]
        self.assertIn("if (!tunOwned() && !LEDGER.mayAttemptRelease(generation) && inFlight.get() == 0) return;", helper)
        self.assertIn("!current.isShutdown() && !current.isTerminated()", helper)
        self.assertIn("Executors.newSingleThreadScheduledExecutor()", helper)
        self.assertIn("synchronized (schedulerLock)", helper)
        self.assertIn("TUN retained: release scheduler could not be restored", helper)
        retry = SERVICE[SERVICE.index("private boolean scheduleTunRetry"):
                        SERVICE.index("private final class TunRetryTask")]
        self.assertIn("synchronized (schedulerLock)", retry)
        watchdog = SERVICE[SERVICE.index("private void scheduleTask"):
                           SERVICE.index("private void stopWatchdog")]
        self.assertIn("synchronized (schedulerLock)", watchdog)

    def test_stale_retry_runner_cannot_clear_or_mutate_a_replacement_task(self):
        schedule = SERVICE[SERVICE.index("private boolean scheduleTunRetry"):
                          SERVICE.index("private final class TunRetryTask")]
        self.assertIn("final long scheduleId = ++tunRetryScheduleSeq;", schedule)
        self.assertIn("new TunRetryTask(cycle, scheduleId)", schedule)
        task = SERVICE[SERVICE.index("private final class TunRetryTask"):
                       SERVICE.index("private void startWatchdog")]
        self.assertIn("private final long scheduleId;", task)
        self.assertIn("runTunRetry(cycle, scheduleId);", task)
        retry = SERVICE[SERVICE.index("private void runTunRetry"):
                        SERVICE.index("private void startWatchdog")]
        self.assertIn("scheduleId != tunRetryScheduleSeq", retry)
        self.assertIn("synchronized (schedulerLock)", retry)
        self.assertIn("if (scheduleId != tunRetryScheduleSeq || cycle != tunRetry.cycle()) return;", retry)

    def test_scheduler_teardown_is_serialized_with_retry_submission(self):
        destroy = SERVICE[SERVICE.index("public void onDestroy()"):
                          SERVICE.index("private static String orEmpty")]
        self.assertIn("synchronized (schedulerLock)", destroy)
        self.assertIn("LEDGER.mayAttemptRelease(generation)", destroy)
        self.assertIn("catch (RuntimeException unavailable)", destroy)
        self.assertIn("TUN retained: release scheduler could not be restored during destroy", destroy)
        self.assertIn("scheduler = null;", destroy)
        retry = SERVICE[SERVICE.index("private void runTunRetry"):
                        SERVICE.index("private void startWatchdog")]
        self.assertIn("shutdownSchedulerIfIdleAfterDestroy();", retry)
        self.assertIn("shutdownSchedulerIfNoStartInFlightAfterDestroy();", retry)
        self.assertNotIn("scheduler = null;", retry)
        # Retry entry and state mutation are fenced under schedulerLock so a stale\n        # scheduled runner cannot clear or advance a replacement retry cycle.\n        self.assertIn("synchronized (schedulerLock)", retry)
        attempt_at = retry.index("tunRetry.onAttempt(")
        lock_at = retry.rindex("synchronized (schedulerLock)", 0, attempt_at)
        open_at = retry.index("{", lock_at)
        depth = 0
        close_at = -1
        for position in range(open_at, len(retry)):
            if retry[position] == "{":
                depth += 1
            elif retry[position] == "}":
                depth -= 1
                if depth == 0:
                    close_at = position
                    break
        self.assertGreater(close_at, attempt_at,
                           "retry cycle validation and onAttempt must be atomic under schedulerLock")
        # Both retirement paths serialize the final shutdown and re-check inFlight
        # while holding schedulerLock, instead of duplicating teardown logic in retry.
        idle_cleanup = SERVICE[SERVICE.index("private void shutdownSchedulerIfIdleAfterDestroy()"):
                               SERVICE.index("private void shutdownSchedulerIfNoStartInFlightAfterDestroy()")]
        stale_cleanup = SERVICE[SERVICE.index("private void shutdownSchedulerIfNoStartInFlightAfterDestroy()"):
                                SERVICE.index("private boolean tunOwned()")]
        self.assertIn("synchronized (schedulerLock)", idle_cleanup)
        self.assertIn("inFlight.get() != 0", idle_cleanup)
        self.assertIn("synchronized (schedulerLock)", stale_cleanup)
        self.assertIn("inFlight.get() != 0", stale_cleanup)
        stop_start = SERVICE.index("private void stopEverything()")
        stop = SERVICE[stop_start: SERVICE.index("private boolean closeTun()", stop_start)]
        self.assertIn("shutdownSchedulerIfIdleAfterDestroy();", stop)
        idle_cleanup = SERVICE[SERVICE.index("private void shutdownSchedulerIfIdleAfterDestroy()"):SERVICE.index("private boolean tunOwned()")]
        self.assertIn("synchronized (schedulerLock)", idle_cleanup)
        self.assertIn("scheduler = null;", idle_cleanup)

    def test_default_network_callback_is_debounced_and_lifecycle_bound(self):
        self.assertIn("registerDefaultNetworkCallback(callback)", SERVICE)
        self.assertIn("unregisterNetworkCallback(callback)", SERVICE)
        self.assertIn("if (Build.VERSION.SDK_INT < 24 || serviceDestroyed) return;", SERVICE)
        self.assertIn("networkCheckPending.compareAndSet(false, true)", SERVICE)
        self.assertIn('queueNetworkHealthCheck("default network available")', SERVICE)
        self.assertIn('queueNetworkHealthCheck("default network lost")', SERVICE)
        self.assertIn("scheduleTask(() ->", SERVICE)
        self.assertIn("checkOnce();", SERVICE)
        self.assertIn("unregisterNetworkCallback();",
                      SERVICE[SERVICE.index("public void onDestroy()"):])
        prepare = (ROOT / "prepare_android.py").read_text(encoding="utf-8")
        self.assertIn("'android.permission.ACCESS_NETWORK_STATE'", prepare)

    def test_service_refuses_xray_start_when_listener_refresh_fails(self):
        self.assertIn("if (core == xrayCore && !xrayCore.refreshListener())", SERVICE)
        self.assertIn("lastError = xrayCore.diagnostic();", SERVICE)
        self.assertIn("return false;", SERVICE[SERVICE.index("if (core == xrayCore && !xrayCore.refreshListener())"):])

    def test_initialization_failure_is_retryable_and_not_latched(self):
        self.assertIn("if (!nativeControllerInitialized)", ADAPTER)
        self.assertIn("manager.setUpListener(service);", ADAPTER)
        self.assertIn("nativeControllerInitialized = true;", ADAPTER)
        self.assertIn("if (!nativeControllerInitialized) return wireOnce();", ADAPTER)

    def test_shadow_snapshot_exposes_ingest_rejection_reasons(self):
        snapshot = SERVICE[SERVICE.index("private Map<String, Object> selectionShadowSnapshot()"):SERVICE.index("public Map<String, Object> getResourceSnapshot()")]
        self.assertIn('out.put("rejected", ingest.rejected);', snapshot)
        self.assertIn('out.put("rejectionReasons", ingest.reasons);', snapshot)
        self.assertIn('out.put("pipelineDiagnostics", selectionOwner.selectionDiagnosticsSnapshot());', snapshot)
        self.assertIn('out.put("gateDiagnostics", selectionOwner.selectionGateDiagnosticsSnapshot());', snapshot)

    def test_shadow_store_persists_valid_ingest_even_when_other_entries_are_rejected(self):
        ingest = SERVICE[SERVICE.index("private void ingestSelectionShadow("):SERVICE.index("private static void appendSelectionResource(")]
        self.assertIn("selectionIngestResult.accepted > 0 || selectionIngestResult.merged > 0", ingest)
        self.assertNotIn("selectionIngestResult.rejected == 0", ingest)
        self.assertIn("store.save();", ingest)

    def test_service_resource_snapshot_uses_monotonic_published_sample(self):
        sample = SERVICE[SERVICE.index("private void sampleProcessResources()"):
                         SERVICE.index("private void openSelectionStore()")]
        self.assertIn("processTelemetry.sample(", sample)
        self.assertNotIn("latestResourceSnapshot", SERVICE)
        snapshot = SERVICE[SERVICE.index("public Map<String, Object> getResourceSnapshot()"):]
        self.assertIn("KingProcessTelemetry.Snapshot s = processTelemetry.latest();", snapshot)

    def test_android_proc_reader_propagates_unavailable_fd_listing(self):
        reader = (ROOT / "android_src/KingAndroidProcReader.java").read_text(encoding="utf-8")
        self.assertIn("String[] list(String path) throws IOException", reader)
        self.assertIn("KingProcessTelemetry.SYSTEM_READER.list(path)", reader)

    def test_lifecycle_state_read_failure_is_treated_as_uncertain_and_keeps_tun(self):
        start = SERVICE.index("private boolean stopCoreNow()")
        end = SERVICE.index("Thread t = new Thread", start)
        stop = SERVICE[start:end]
        self.assertIn("catch (Throwable lifecycleError)", stop)
        self.assertIn("uncertain = true;", stop)
        self.assertIn("KingTunGenerationLedger.NativeState.UNCERTAIN", stop)
        self.assertIn("closeTunAfterCoreStop = true;", stop)
        self.assertIn("requestTunRelease(lastError);", stop)
        self.assertIn("retaining TUN until stop is verified", stop)

    def test_adapter_never_owns_or_closes_borrowed_tun_fd(self):
        self.assertNotIn("ParcelFileDescriptor", ADAPTER)
        self.assertNotIn("close(tunFd", ADAPTER)
        self.assertIn("manager.startCore(config, tunFd)", ADAPTER)

    def test_destroy_keeps_release_scheduler_for_inflight_start_and_ledger_owner(self):
        destroy = SERVICE[SERVICE.index("public void onDestroy()"):
                          SERVICE.index("private static String orEmpty")]
        self.assertLess(destroy.index("requestStop();"),
                        destroy.index("ensureTunReleaseScheduler();"))
        helper = SERVICE[SERVICE.index("private void ensureTunReleaseScheduler()"):
                         SERVICE.index("private static String orEmpty")]
        self.assertIn("inFlight.get() == 0", helper)
        self.assertIn("LEDGER.mayAttemptRelease(generation)", helper)
        cleanup = SERVICE[SERVICE.index("private void stopEverything()"):
                          SERVICE.index("private boolean closeTun()")]
        self.assertIn("shutdownSchedulerIfIdleAfterDestroy();", cleanup)
        release = SERVICE[SERVICE.index("private void shutdownSchedulerIfIdleAfterDestroy()"):
                          SERVICE.index("private boolean tunOwned()")]
        self.assertIn("inFlight.get() != 0", release)
        self.assertIn("LEDGER.mayAttemptRelease(generation)", release)
        bring_up = SERVICE[SERVICE.index("private boolean bringUp(Srv s, int myAttempt)"):
                           SERVICE.index("private void requestTunRelease")]
        self.assertIn("shutdownSchedulerIfIdleAfterDestroy();", bring_up)

    def test_start_channel_forwards_primary_resource_provenance(self):
        main = (ROOT / "android_src/MainActivity.kt").read_text(encoding="utf-8")
        self.assertIn("KingVpnService.EXTRA_SOURCE_KIND", main)
        self.assertIn('call.argument<String>("sourceKind") ?: "ONLINE"', main)
        self.assertIn("KingVpnService.EXTRA_SOURCE_ID", main)
        self.assertIn('call.argument<String>("sourceId") ?: "start-payload"', main)

    def test_selection_owner_is_ingested_as_shadow_without_changing_live_order(self):
        self.assertIn("new KingSelectionOwner(false)", SERVICE)
        self.assertIn("ingestSelectionShadow(first, backups)", SERVICE)
        self.assertIn("selectionOwner.ingest(payload.toString()", SERVICE)
        self.assertIn('out.put("decisionPath", false)', SERVICE)
        self.assertIn('out.put("selectionShadow", selectionShadowSnapshot())', SERVICE)
        self.assertIn("KingSecureRegistryStore.open(", SERVICE)
        self.assertIn("new KingAndroidKeystoreProvider()", SERVICE)
        self.assertIn("store.save()", SERVICE)
        self.assertIn('out.put("storeStatus", selectionStoreStatus)', SERVICE)
        self.assertIn('out.put("storeReason", store == null ? null : store.reason())', SERVICE)
        self.assertIn('out.put("skippedStoredRecords", store == null ? 0 : store.skipped())', SERVICE)
        self.assertIn("encryptedStoreAvailable", SERVICE)
        self.assertIn('out.put("persisted", selectionStore != null\n                && selectionStore.status() == KingSecureRegistryStore.Status.READY)', SERVICE)
        self.assertIn("king-xray-resources.enc", SERVICE)
        self.assertIn("selectionOwner.folderHealth(\"xray\", observedAtMs)", SERVICE)
        self.assertIn('out.put("pipelineDiagnostics", selectionOwner.selectionDiagnosticsSnapshot())', SERVICE)
        self.assertIn('out.put("gateDiagnostics", selectionOwner.selectionGateDiagnosticsSnapshot())', SERVICE)
        self.assertIn('counts.put("pendingVerification", stats.pendingVerification)', SERVICE)
        self.assertIn('counts.put("recoveryPending", stats.recoveryPending)', SERVICE)
        self.assertNotIn("selectionOwner.choose(", SERVICE)
        self.assertIn('o.put("sourceKind", s.sourceKind)', SERVICE)
        self.assertIn('o.put("sourceId", s.sourceId)', SERVICE)
        self.assertIn('o.optString("sourceKind", "ONLINE")', SERVICE)


if __name__ == "__main__":
    unittest.main()

