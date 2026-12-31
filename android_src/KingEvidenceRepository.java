package com.kingvpn.king_vpn;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Bounded, thread-safe store of transport runs keyed by (config, core).
 * Runs older than the TTL are never returned. The file format is line based with hex-encoded text
 * fields, so configs with tabs, newlines or non-ASCII characters round-trip exactly.
 */
public final class KingEvidenceRepository {

    private static final String HEADER = "KING-EVIDENCE v1";
    private static final int FIELDS = 16;

    private final LinkedHashMap<String, ArrayDeque<KingTransportMeasurement>> runs = new LinkedHashMap<>();
    private int skippedOnLoad = 0;
    /** Changes on every accepted mutation, including replacements after a per-key queue reaches its cap. */
    private long revision = 0L;

    public synchronized long revision() {
        return revision;
    }

    private void bumpRevision() {
        // A wrapping generation is safer than saturation: the selection cache has a short TTL,
        // so a changed signed revision always invalidates its current entry even at Long.MAX_VALUE.
        revision++;
    }

    /** Same key the failover planner uses: config, a NUL separator, and the normalized core. */
    public static String keyOf(String configKey, String coreId) {
        return configKey + "\u0000" + KingCoreIds.normalize(coreId);
    }

    public synchronized void record(KingTransportMeasurement m) {
        if (m == null) {
            throw new IllegalArgumentException("measurement is required");
        }
        String key = keyOf(m.configKey, m.coreId);
        ArrayDeque<KingTransportMeasurement> queue = runs.get(key);
        if (queue == null) {
            queue = new ArrayDeque<>();
            runs.put(key, queue);
        }
        queue.addLast(m);
        bumpRevision();
        while (queue.size() > KingEvidencePolicy.MAX_RUNS_PER_KEY) {
            queue.removeFirst();
        }
        while (runs.size() > KingEvidencePolicy.MAX_KEYS) {
            Iterator<String> oldest = runs.keySet().iterator();
            oldest.next();
            oldest.remove();
        }
    }

    /**
     * Records a complete batch while holding the repository monitor for the whole operation.
     * Inputs are validated before the first mutation, so readers never observe a partial batch.
     */
    public synchronized void recordAll(List<KingTransportMeasurement> measurements) {
        if (measurements == null) {
            throw new IllegalArgumentException("measurements are required");
        }
        List<KingTransportMeasurement> batch = new ArrayList<>(measurements);
        for (KingTransportMeasurement measurement : batch) {
            if (measurement == null) {
                throw new IllegalArgumentException("measurement batch contains null");
            }
        }
        for (KingTransportMeasurement measurement : batch) {
            record(measurement);
        }
    }

    /** Fresh runs for one pair, oldest first. Stale or future-dated runs are excluded. */
    public synchronized List<KingTransportMeasurement> window(String configKey, String coreId, long nowMs) {
        List<KingTransportMeasurement> out = new ArrayList<>();
        ArrayDeque<KingTransportMeasurement> queue = runs.get(keyOf(configKey, coreId));
        if (queue == null) {
            return out;
        }
        for (KingTransportMeasurement m : queue) {
            if (KingEvidencePolicy.isFresh(m.observedAtMs, nowMs)) {
                out.add(m);
            }
        }
        return out;
    }

    /**
     * Fresh measurements for one pair and one execution run, oldest first.
     * The returned snapshot is detached from the repository queue and cannot mutate stored history.
     */
    public synchronized List<KingTransportMeasurement> windowForRun(
            String configKey, String coreId, String runId, long nowMs) {
        if (configKey == null || configKey.trim().isEmpty()
                || coreId == null || coreId.trim().isEmpty()
                || runId == null || runId.trim().isEmpty()) {
            throw new IllegalArgumentException("config, core and runId are required");
        }
        List<KingTransportMeasurement> out = new ArrayList<>();
        ArrayDeque<KingTransportMeasurement> queue = runs.get(keyOf(configKey, coreId));
        if (queue == null) return out;
        for (KingTransportMeasurement measurement : queue) {
            if (runId.equals(measurement.runId)
                    && KingEvidencePolicy.isFresh(measurement.observedAtMs, nowMs)) {
                out.add(measurement);
            }
        }
        return out;
    }

    /**
     * Takes one atomic, detached evidence snapshot for all candidates in a selection batch.
     * Every candidate is evaluated against the same repository state; concurrent records are
     * visible either to the whole snapshot or to the next one, never to only part of this batch.
     */
    public synchronized Map<String, List<KingTransportMeasurement>> snapshotForRun(
            List<KingFailoverPlanner.Candidate> candidates, String runId, long nowMs) {
        if (candidates == null || runId == null || runId.trim().isEmpty()) {
            throw new IllegalArgumentException("candidates and runId are required");
        }
        Map<String, List<KingTransportMeasurement>> snapshot = new LinkedHashMap<>();
        for (KingFailoverPlanner.Candidate candidate : candidates) {
            if (candidate == null || candidate.config == null || candidate.config.trim().isEmpty()
                    || candidate.coreId == null || candidate.coreId.trim().isEmpty()) {
                throw new IllegalArgumentException("candidate config and core are required");
            }
            String key = keyOf(candidate.config, candidate.coreId);
            if (snapshot.containsKey(key)) continue;
            ArrayDeque<KingTransportMeasurement> queue = runs.get(key);
            List<KingTransportMeasurement> selected = new ArrayList<>();
            if (queue != null) {
                for (KingTransportMeasurement measurement : queue) {
                    if (runId.equals(measurement.runId)
                            && KingEvidencePolicy.isFresh(measurement.observedAtMs, nowMs)) {
                        selected.add(measurement);
                    }
                }
            }
            snapshot.put(key, Collections.unmodifiableList(selected));
        }
        return Collections.unmodifiableMap(snapshot);
    }

    public synchronized int keyCount() {
        return runs.size();
    }

    public synchronized int runCount() {
        int total = 0;
        for (ArrayDeque<KingTransportMeasurement> q : runs.values()) {
            total += q.size();
        }
        return total;
    }

    public synchronized int skippedOnLoad() {
        return skippedOnLoad;
    }

    /** Drops stale runs and pairs left with no runs. Returns the number of runs removed. */
    public synchronized int pruneExpired(long nowMs) {
        int removed = 0;
        Iterator<Map.Entry<String, ArrayDeque<KingTransportMeasurement>>> it = runs.entrySet().iterator();
        while (it.hasNext()) {
            ArrayDeque<KingTransportMeasurement> q = it.next().getValue();
            Iterator<KingTransportMeasurement> qi = q.iterator();
            while (qi.hasNext()) {
                if (!KingEvidencePolicy.isFresh(qi.next().observedAtMs, nowMs)) {
                    qi.remove();
                    removed++;
                }
            }
            if (q.isEmpty()) {
                it.remove();
            }
        }
        if (removed > 0) bumpRevision();
        return removed;
    }

    public synchronized void save(File file) throws IOException {
        File tmp = new File(file.getPath() + ".tmp");
        try (FileOutputStream stream = new FileOutputStream(tmp);
             BufferedWriter w = new BufferedWriter(new OutputStreamWriter(stream, StandardCharsets.UTF_8))) {
            w.write(HEADER);
            w.newLine();
            for (ArrayDeque<KingTransportMeasurement> q : runs.values()) {
                for (KingTransportMeasurement m : q) {
                    w.write(encode(m));
                    w.newLine();
                }
            }
            w.flush();
            stream.getFD().sync();
        }
        KingAtomicFile.replace(tmp, file);
    }

    /** Loads a saved file. A missing file gives an empty store; malformed lines are counted and skipped. */
    public static KingEvidenceRepository load(File file) throws IOException {
        KingEvidenceRepository repo = new KingEvidenceRepository();
        if (!file.exists()) {
            return repo;
        }
        try (BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(file), StandardCharsets.UTF_8))) {
            String first = r.readLine();
            if (!HEADER.equals(first)) {
                throw new IOException("unknown evidence file format");
            }
            String line;
            while ((line = r.readLine()) != null) {
                if (line.isEmpty()) {
                    continue;
                }
                try {
                    repo.record(decode(line));
                } catch (RuntimeException e) {
                    repo.skippedOnLoad++;
                }
            }
        }
        return repo;
    }

    static String encode(KingTransportMeasurement m) {
        return String.join("\t",
                hex(m.configKey),
                hex(m.coreId),
                hex(m.runId),
                Long.toString(m.observedAtMs),
                m.failure.name(),
                Double.toString(m.latencyMs),
                Long.toString(m.transferBytes),
                Long.toString(m.transferNanos),
                Integer.toString(m.probesSent),
                Integer.toString(m.probesLost),
                bit(m.ipv4Resolved),
                bit(m.ipv6Resolved),
                bit(m.dnsOk),
                bit(m.runtimeObserved),
                tri(m.dnsLeakPassed),
                tri(m.ipLeakPassed));
    }

    static KingTransportMeasurement decode(String line) {
        String[] f = line.split("\t", -1);
        if (f.length != FIELDS) {
            throw new IllegalArgumentException("field count");
        }
        return new KingTransportMeasurement(
                unhex(f[0]), unhex(f[1]), unhex(f[2]),
                Long.parseLong(f[3]),
                KingTransportMeasurement.Failure.valueOf(f[4]),
                Double.parseDouble(f[5]),
                Long.parseLong(f[6]),
                Long.parseLong(f[7]),
                Integer.parseInt(f[8]),
                Integer.parseInt(f[9]),
                readBit(f[10]), readBit(f[11]), readBit(f[12]), readBit(f[13]),
                readTri(f[14]), readTri(f[15]));
    }

    private static String hex(String s) {
        byte[] b = s.getBytes(StandardCharsets.UTF_8);
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) {
            sb.append(Character.forDigit((x >> 4) & 0xF, 16)).append(Character.forDigit(x & 0xF, 16));
        }
        return sb.toString();
    }

    private static String unhex(String s) {
        if (s.length() % 2 != 0) {
            throw new IllegalArgumentException("odd hex length");
        }
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) {
            int hi = Character.digit(s.charAt(2 * i), 16);
            int lo = Character.digit(s.charAt(2 * i + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("bad hex");
            }
            b[i] = (byte) ((hi << 4) | lo);
        }
        return new String(b, StandardCharsets.UTF_8);
    }

    private static String bit(boolean v) {
        return v ? "1" : "0";
    }

    private static boolean readBit(String s) {
        if ("1".equals(s)) return true;
        if ("0".equals(s)) return false;
        throw new IllegalArgumentException("bad bit");
    }

    private static String tri(Boolean v) {
        return v == null ? "-" : (v ? "1" : "0");
    }

    private static Boolean readTri(String s) {
        if ("-".equals(s)) return null;
        return readBit(s);
    }
}
