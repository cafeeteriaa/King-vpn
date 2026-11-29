package com.kingvpn.king_vpn;

import android.app.ActivityManager;
import android.app.ApplicationExitInfo;
import android.content.Context;
import android.os.Build;
import android.os.Process;
import android.util.AtomicFile;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Bounded, privacy-aware process diagnostics for KING VPN.
 *
 * The recorder is deliberately best-effort: a diagnostic failure must never
 * replace, swallow, or delay Android's original uncaught-exception handling.
 * All persistent files live in the app-private files directory.
 */
public final class KingDiag {
    private static final String CRASH_FILE = "king_last_crash.txt";
    private static final String SEEN_FILE = "king_diag_seen.txt";

    private static final int MAX_CRASH_CHARS = 8 * 1024;
    private static final int MAX_CRASH_READ_BYTES = 12 * 1024;
    private static final int MAX_NATIVE_TRACE_BYTES = 160 * 1024;
    private static final int MAX_ANR_TRACE_BYTES = 256 * 1024;
    private static final int MAX_EXIT_RECORDS = 12;
    private static final int MAX_REPORTED_EXITS = 5;

    private static final Object INSTALL_LOCK = new Object();
    private static final Object CRASH_LOCK = new Object();
    private static final Object EXIT_LOCK = new Object();

    private static volatile boolean installed;

    private static final Pattern SECRET_ASSIGNMENT = Pattern.compile(
            "(?i)(api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
                    + "token|secret|uuid|password|authorization)"
                    + "\\s*[:=]\\s*[^\\s,;]+");
    private static final Pattern BEARER_SECRET = Pattern.compile(
            "(?i)\\bBearer\\s+[A-Za-z0-9._~+/=-]{8,}");
    private static final Pattern URL_CREDENTIALS = Pattern.compile(
            "(?i)https?://[^/\\s:@]+:[^@\\s]+@");
    private static final Pattern CONFIG_URI = Pattern.compile(
            "(?i)\\b(?:vmess|vless|trojan|ss|hy2|hysteria2|socks5?)://[^\\s]+");
    private static final Pattern PRIVATE_KEY_HEADER = Pattern.compile(
            "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----");

    private KingDiag() {
    }

    private static Context appContext(Context context) {
        if (context == null) return null;
        Context application = context.getApplicationContext();
        return application != null ? application : context;
    }

    /**
     * Installs one process-wide handler. The installed flag is set only after
     * the handler is actually registered, so a transient failure can retry.
     */
    public static void install(Context context) {
        synchronized (INSTALL_LOCK) {
            if (installed) return;
            try {
                final Context app = appContext(context);
                if (app == null) return;

                final Thread.UncaughtExceptionHandler previous =
                        Thread.getDefaultUncaughtExceptionHandler();

                Thread.UncaughtExceptionHandler recorder =
                        new Thread.UncaughtExceptionHandler() {
                    @Override
                    public void uncaughtException(Thread thread, Throwable error) {
                        try {
                            recordCrash(app, thread, error);
                        } catch (Throwable ignored) {
                            // Diagnostics must never hide the original crash.
                        }

                        if (previous != null) {
                            previous.uncaughtException(thread, error);
                        } else {
                            // Preserve fatal process termination if Android has
                            // not installed a previous default handler.
                            Process.killProcess(Process.myPid());
                            System.exit(10);
                        }
                    }
                };

                Thread.setDefaultUncaughtExceptionHandler(recorder);
                installed = true;
            } catch (Throwable ignored) {
                // App startup must remain independent of diagnostics.
            }
        }
    }

    private static String processName() {
        InputStream input = null;
        try {
            input = new FileInputStream("/proc/self/cmdline");
            byte[] bytes = readBounded(input, 256);
            String raw = new String(bytes, StandardCharsets.UTF_8);
            int end = raw.indexOf('\0');
            return end >= 0 ? raw.substring(0, end) : raw;
        } catch (Throwable ignored) {
            return "?";
        } finally {
            closeQuietly(input);
        }
    }

    private static void recordCrash(Context app, Thread thread, Throwable error)
            throws IOException {
        if (app == null || error == null) return;

        BoundedWriter bounded = new BoundedWriter(MAX_CRASH_CHARS);
        java.io.PrintWriter writer = new java.io.PrintWriter(bounded);
        String timestamp = new SimpleDateFormat(
                "yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date());

        writer.println(timestamp
                + " proc=" + processName()
                + " thread=" + (thread == null ? "?" : thread.getName()));
        error.printStackTrace(writer);
        writer.flush();

        byte[] bytes = bounded.value().getBytes(StandardCharsets.UTF_8);
        synchronized (CRASH_LOCK) {
            writeAtomic(new AtomicFile(new File(app.getFilesDir(), CRASH_FILE)), bytes);
        }
    }

    /** Writes a complete replacement atomically, including an fsync. */
    private static void writeAtomic(AtomicFile file, byte[] bytes) throws IOException {
        FileOutputStream output = null;
        try {
            output = file.startWrite();
            output.write(bytes);
            output.getFD().sync();
            file.finishWrite(output);
            output = null;
        } catch (IOException | RuntimeException error) {
            if (output != null) {
                try {
                    file.failWrite(output);
                } catch (Throwable ignored) {
                    // Preserve the original write failure.
                }
            }
            throw error;
        }
    }

    private static String redact(String value) {
        if (value == null || value.length() == 0) return "";
        String safe = URL_CREDENTIALS.matcher(value).replaceAll("https://[REDACTED]@");
        safe = CONFIG_URI.matcher(safe).replaceAll("[CONFIG-URI-REDACTED]");
        safe = BEARER_SECRET.matcher(safe).replaceAll("Bearer [REDACTED]");
        safe = SECRET_ASSIGNMENT.matcher(safe).replaceAll("$1=[REDACTED]");
        safe = PRIVATE_KEY_HEADER.matcher(safe).replaceAll("[PRIVATE-KEY-REDACTED]");
        return safe;
    }

    private static String clip(String value, int maximum) {
        if (value == null) return "";
        String safe = redact(value);
        StringBuilder normalized = new StringBuilder(Math.min(safe.length(), maximum));
        for (int i = 0; i < safe.length() && normalized.length() < maximum; i++) {
            char c = safe.charAt(i);
            if (c == '\n' || c == '\r' || c == '\t') {
                normalized.append(' ');
            } else if (c >= 0x20 && c != 0x7f) {
                normalized.append(c);
            }
        }
        String result = normalized.toString().trim();
        return result.length() > maximum ? result.substring(0, maximum) : result;
    }

    private static void closeQuietly(java.io.Closeable closeable) {
        try {
            if (closeable != null) closeable.close();
        } catch (Throwable ignored) {
            // Diagnostics must not throw while closing.
        }
    }

    private static byte[] readBounded(InputStream input, int maximumBytes)
            throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream(
                Math.min(maximumBytes, 8192));
        byte[] buffer = new byte[4096];
        int total = 0;
        int count;
        while (total < maximumBytes
                && (count = input.read(buffer, 0,
                Math.min(buffer.length, maximumBytes - total))) > 0) {
            output.write(buffer, 0, count);
            total += count;
        }
        return output.toByteArray();
    }

    private static long readSeen(Context app) {
        InputStream input = null;
        try {
            AtomicFile file = new AtomicFile(new File(app.getFilesDir(), SEEN_FILE));
            // openRead() also restores an AtomicFile backup left by an interrupted write.
            input = file.openRead();
            byte[] bytes = readBounded(input, 64);
            String value = new String(bytes, StandardCharsets.UTF_8).trim();
            return value.length() == 0 ? 0L : Long.parseLong(value);
        } catch (Throwable ignored) {
            return 0L;
        } finally {
            closeQuietly(input);
        }
    }

    private static void writeSeen(Context app, long timestamp) {
        try {
            AtomicFile file = new AtomicFile(new File(app.getFilesDir(), SEEN_FILE));
            writeAtomic(file, String.valueOf(timestamp).getBytes(StandardCharsets.UTF_8));
        } catch (Throwable ignored) {
            // If persistence fails, a duplicate diagnostic is safer than data loss.
        }
    }

    /**
     * Returns the previous Java crash once. The crash file is removed only
     * after it has been read successfully.
     */
    public static String takeLastCrash(Context context) {
        Context app = appContext(context);
        if (app == null) return "";

        synchronized (CRASH_LOCK) {
            AtomicFile file = new AtomicFile(new File(app.getFilesDir(), CRASH_FILE));
            InputStream input = null;
            try {
                // openRead() recovers a backup if the process died mid-write.
                input = file.openRead();
                byte[] bytes = readBounded(input, MAX_CRASH_READ_BYTES);
                String raw = new String(bytes, StandardCharsets.UTF_8);
                closeQuietly(input);
                input = null;
                String report = digest(raw);
                file.delete();
                return report;
            } catch (Throwable ignored) {
                return "";
            } finally {
                closeQuietly(input);
            }
        }
    }

    /** First stack frames and a bounded "Caused by" chain. */
    private static String digest(String text) {
        List<String> lines = new ArrayList<String>();
        String[] source = text.split("\\r?\\n");
        int frames = 0;
        int causes = 0;

        for (int index = 0; index < source.length && lines.size() < 16; index++) {
            String line = source[index].trim();
            if (line.length() == 0) continue;

            if (index == 0) {
                lines.add(line);
                continue;
            }
            if (line.startsWith("at ")) {
                int frameLimit = causes == 0 ? 6 : 4;
                if (frames < frameLimit) {
                    lines.add(line);
                    frames++;
                }
                continue;
            }
            if (line.startsWith("Caused by:")) {
                if (causes >= 3) continue;
                causes++;
                frames = 0;
                lines.add(line);
                continue;
            }
            if (line.startsWith("...")) continue;
            if (frames == 0 && causes == 0) lines.add(line);
        }

        StringBuilder result = new StringBuilder();
        for (int index = 0; index < lines.size(); index++) {
            result.append("CRASH-JAVA")
                    .append(index + 1)
                    .append(' ')
                    .append(clip(lines.get(index), 260))
                    .append('\n');
        }
        return result.toString();
    }

    private static String reasonName(int reason) {
        switch (reason) {
            case 1: return "EXIT_SELF";
            case 2: return "SIGNALED";
            case 3: return "LOW_MEMORY";
            case 4: return "CRASH";
            case 5: return "CRASH_NATIVE";
            case 6: return "ANR";
            case 7: return "INITIALIZATION_FAILURE";
            case 8: return "PERMISSION_CHANGE";
            case 9: return "EXCESSIVE_RESOURCE_USAGE";
            case 10: return "USER_REQUESTED";
            case 11: return "USER_STOPPED";
            case 12: return "DEPENDENCY_DIED";
            case 13: return "OTHER";
            case 14: return "FREEZER";
            case 15: return "PACKAGE_STATE_CHANGE";
            case 16: return "PACKAGE_UPDATED";
            default: return "UNKNOWN(" + reason + ")";
        }
    }

    /** Normal user exits and expected package transitions are intentionally ignored. */
    private static boolean interesting(int reason) {
        switch (reason) {
            case 2:  // SIGNALED
            case 3:  // LOW_MEMORY
            case 4:  // CRASH
            case 5:  // CRASH_NATIVE
            case 6:  // ANR
            case 7:  // INITIALIZATION_FAILURE
            case 9:  // EXCESSIVE_RESOURCE_USAGE
            case 12: // DEPENDENCY_DIED
            case 13: // OTHER
            case 14: // FREEZER
                return true;
            default:
                return false;
        }
    }

    /**
     * Returns recent abnormal process exits on Android 11+. All trace reads
     * are byte-bounded, results are capped, and duplicate reads are serialized.
     */
    @android.annotation.TargetApi(30)
    public static String lastExits(Context context) {
        if (Build.VERSION.SDK_INT < 30) return "";
        Context app = appContext(context);
        if (app == null) return "";

        synchronized (EXIT_LOCK) {
            StringBuilder output = new StringBuilder();
            try {
                ActivityManager manager = (ActivityManager) app.getSystemService(
                        Context.ACTIVITY_SERVICE);
                if (manager == null) return "";

                List<ApplicationExitInfo> records =
                        manager.getHistoricalProcessExitReasons(
                                null, 0, MAX_EXIT_RECORDS);
                if (records == null || records.isEmpty()) return "";

                List<ApplicationExitInfo> ordered =
                        new ArrayList<ApplicationExitInfo>(records);
                Collections.sort(ordered, new Comparator<ApplicationExitInfo>() {
                    @Override
                    public int compare(ApplicationExitInfo left,
                                       ApplicationExitInfo right) {
                        return Long.compare(right.getTimestamp(), left.getTimestamp());
                    }
                });

                long seen = readSeen(app);
                long newest = seen;
                long now = System.currentTimeMillis();
                int shown = 0;

                for (ApplicationExitInfo info : ordered) {
                    long timestamp = info.getTimestamp();
                    if (timestamp > newest) newest = timestamp;
                    if (shown >= MAX_REPORTED_EXITS || timestamp <= seen) continue;

                    long ageMinutes = Math.max(0L, (now - timestamp) / 60000L);
                    if (ageMinutes > 24L * 60L) continue;

                    int reason = info.getReason();
                    if (!interesting(reason)) continue;

                    shown++;
                    StringBuilder line = new StringBuilder();
                    line.append("PROC-EXIT").append(shown)
                            .append(' ').append(reasonName(reason))
                            .append(" \u2022 ").append(ageMinutes).append(" min ago")
                            .append(" \u2022 proc=").append(clip(info.getProcessName(), 100))
                            .append(" \u2022 status=").append(info.getStatus())
                            .append(" \u2022 imp=").append(info.getImportance())
                            .append(" \u2022 rss=").append(info.getRss() / 1024L).append("MB");

                    String description = info.getDescription();
                    if (description != null && description.length() > 0) {
                        line.append(" \u2022 ").append(clip(description, 100));
                    }
                    output.append(clip(line.toString(), 280)).append('\n');

                    if (reason == 5) {
                        nativeHints(output, info, shown);
                    } else if (reason == 6) {
                        anrHints(output, info, shown);
                    }
                }

                if (newest > seen) writeSeen(app, newest);
            } catch (Throwable ignored) {
                // Do not leak exception messages or allow diagnostics to affect the app.
                if (output.length() == 0) {
                    output.append("PROC-EXIT0 diagnostics-unavailable\n");
                }
            }
            return output.toString();
        }
    }

    /** Extracts a few printable native-crash hints from a bounded tombstone. */
    @android.annotation.TargetApi(30)
    private static void nativeHints(
            StringBuilder output, ApplicationExitInfo info, int index) {
        InputStream input = null;
        try {
            input = info.getTraceInputStream();
            if (input == null) return;

            byte[] bytes = readBounded(input, MAX_NATIVE_TRACE_BYTES);
            LinkedHashSet<String> candidates = new LinkedHashSet<String>();
            StringBuilder current = new StringBuilder();

            for (int position = 0; position <= bytes.length
                    && candidates.size() < 24; position++) {
                int value = position < bytes.length ? (bytes[position] & 0xff) : 0;
                if (value >= 32 && value < 127) {
                    if (current.length() < 512) current.append((char) value);
                    continue;
                }

                if (current.length() >= 8) {
                    String candidate = current.toString();
                    String lower = candidate.toLowerCase(Locale.US);
                    if (lower.contains(".so") || lower.contains("panic")
                            || lower.contains("fatal") || lower.contains("abort")
                            || lower.contains("sig") || lower.contains("runtime")
                            || lower.contains("goroutine") || lower.contains("gojni")
                            || lower.contains("xray") || lower.contains("v2ray")
                            || lower.contains("tun")) {
                        candidates.add(candidate);
                    }
                }
                current.setLength(0);
            }

            int count = 0;
            for (String candidate : candidates) {
                if (count >= 6) break;
                count++;
                output.append("PROC-EXIT").append(index)
                        .append("-NATIVE").append(count).append(' ')
                        .append(clip(candidate, 180)).append('\n');
            }
        } catch (Throwable ignored) {
            // The main process-exit record is still useful.
        } finally {
            closeQuietly(input);
        }
    }

    /** Reads only a bounded prefix of an ANR trace and reports main-thread frames. */
    @android.annotation.TargetApi(30)
    private static void anrHints(
            StringBuilder output, ApplicationExitInfo info, int index) {
        InputStream input = null;
        try {
            input = info.getTraceInputStream();
            if (input == null) return;

            byte[] bytes = readBounded(input, MAX_ANR_TRACE_BYTES);
            String trace = new String(bytes, StandardCharsets.UTF_8);
            String[] lines = trace.split("\\r?\\n");
            boolean inMain = false;
            int shown = 0;
            int inspected = 0;

            for (String line : lines) {
                if (inspected++ >= 6000 || shown >= 10) break;
                if (!inMain) {
                    if (line.startsWith("\"main\" prio=")) inMain = true;
                    continue;
                }

                String trimmed = line.trim();
                if (trimmed.length() == 0) break;
                shown++;
                output.append("PROC-EXIT").append(index)
                        .append("-ANR").append(shown).append(' ')
                        .append(clip(trimmed, 180)).append('\n');
            }
        } catch (Throwable ignored) {
            // The main process-exit record is still useful.
        } finally {
            closeQuietly(input);
        }
    }

    /** Small writer that never retains more than the configured crash-text budget. */
    private static final class BoundedWriter extends Writer {
        private final StringBuilder buffer;
        private final int maximum;
        private boolean truncated;

        BoundedWriter(int maximum) {
            this.maximum = Math.max(1, maximum);
            this.buffer = new StringBuilder(Math.min(this.maximum, 4096));
        }

        @Override
        public void write(char[] chars, int offset, int length) {
            if (chars == null || length <= 0) return;
            int remaining = maximum - buffer.length();
            int accepted = Math.min(remaining, length);
            if (accepted > 0) buffer.append(chars, offset, accepted);
            if (accepted < length) truncated = true;
        }

        @Override
        public void write(String value, int offset, int length) {
            if (value == null || length <= 0) return;
            int remaining = maximum - buffer.length();
            int accepted = Math.min(remaining, length);
            if (accepted > 0) buffer.append(value, offset, offset + accepted);
            if (accepted < length) truncated = true;
        }

        @Override
        public void flush() {
            // In-memory bounded writer.
        }

        @Override
        public void close() {
            // In-memory bounded writer.
        }

        String value() {
            if (!truncated) return buffer.toString();
            String result = buffer.toString();
            String marker = "\n[diagnostic stack truncated]";
            if (result.length() + marker.length() <= maximum) return result + marker;
            return result.substring(0, Math.max(0, maximum - marker.length())) + marker;
        }
    }
}
