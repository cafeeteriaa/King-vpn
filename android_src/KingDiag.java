package com.kingvpn.king_vpn;

import android.app.ActivityManager;
import android.app.ApplicationExitInfo;
import android.content.Context;
import android.os.Build;
import android.os.Process;
import android.util.AtomicFile;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;

/**
 * KINGDIAG: records why the app process died, so the next in-app error report can show it.
 *
 * Sources:
 *  1) Java crash: a default UncaughtExceptionHandler writes a bounded stack report and delegates
 *     to the previous handler, preserving Android's normal crash handling.
 *  2) Process death: ApplicationExitInfo (Android 11+) reports Java/native crashes, ANRs,
 *     low-memory kills, and other abnormal exits on the next app start.
 *
 * Diagnostics are best-effort and must never become a reason for a crash. All exported text is
 * bounded and passed through credential/config redaction before it leaves this class.
 */
public final class KingDiag {
    private static final String CRASH_FILE = "king_last_crash.txt";
    private static final String SEEN_FILE = "king_diag_seen.txt";
    private static final int MAX_CRASH_BYTES = 8000;
    private static final int MAX_NATIVE_TRACE_BYTES = 160 * 1024;
    private static volatile boolean installed = false;

    private KingDiag() {
    }

    private static Context appCtx(Context context) {
        Context app = context.getApplicationContext();
        return app != null ? app : context;
    }

    /** Safe to call many times; never throws and installs at most one handler. */
    public static synchronized void install(Context context) {
        try {
            if (installed || context == null) return;
            final Context app = appCtx(context);
            final Thread.UncaughtExceptionHandler previous =
                    Thread.getDefaultUncaughtExceptionHandler();
            Thread.setDefaultUncaughtExceptionHandler(new Thread.UncaughtExceptionHandler() {
                @Override
                public void uncaughtException(Thread thread, Throwable error) {
                    try {
                        recordCrash(app, thread, error);
                    } catch (Throwable ignored) {
                        // The recorder must never hide the original crash.
                    }
                    try {
                        if (previous != null) previous.uncaughtException(thread, error);
                    } catch (Throwable ignored) {
                        // A broken previous handler must not leave the crashed process alive.
                    }
                    try {
                        Process.killProcess(Process.myPid());
                    } catch (Throwable ignored) {
                        // The runtime still terminates the uncaught thread.
                    }
                }
            });
            installed = true;
        } catch (Throwable ignored) {
            // Diagnostics must never prevent application startup.
        }
    }

    private static String procName() {
        BufferedReader reader = null;
        try {
            reader = new BufferedReader(new FileReader("/proc/self/cmdline"));
            String value = reader.readLine();
            if (value != null) {
                int terminator = value.indexOf('\0');
                return terminator >= 0 ? value.substring(0, terminator) : value;
            }
        } catch (Throwable ignored) {
            // Fall through to the unknown process name.
        } finally {
            closeQuietly(reader);
        }
        return "?";
    }

    private static void recordCrash(Context app, Thread thread, Throwable error) throws Exception {
        StringWriter writer = new StringWriter();
        PrintWriter printer = new PrintWriter(writer);
        printer.println(new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date())
                + " proc=" + procName() + " thread=" + (thread == null ? "?" : thread.getName()));
        if (error != null) error.printStackTrace(printer);
        printer.flush();

        // Redact before truncation and persistence so raw credentials never enter the crash file.
        String body = redactSensitive(writer.toString());
        byte[] bodyBytes = body.getBytes("UTF-8");
        int boundedLength = Math.min(bodyBytes.length, MAX_CRASH_BYTES);
        // Keep the persisted limit in bytes (not UTF-16 chars) and never split a
        // multi-byte UTF-8 code point at the truncation boundary.
        while (boundedLength < bodyBytes.length && boundedLength > 0
                && (bodyBytes[boundedLength] & 0xc0) == 0x80) {
            boundedLength--;
        }

        // AtomicFile prevents a torn report if the process dies while the snapshot is written.
        AtomicFile atomic = new AtomicFile(new File(app.getFilesDir(), CRASH_FILE));
        FileOutputStream output = null;
        try {
            output = atomic.startWrite();
            output.write(bodyBytes, 0, boundedLength);
            output.getFD().sync();
            atomic.finishWrite(output);
            output = null;
        } catch (Exception failure) {
            if (output != null) {
                try {
                    atomic.failWrite(output);
                } catch (Throwable ignored) {
                    // Preserve the original recorder failure.
                }
            }
            throw failure;
        }
    }

    /**
     * Remove credential-bearing material from crash strings, tombstone fragments and ANR frames.
     * Keep exception classes, method names and safe diagnostic context.
     */
    private static String redactSensitive(String input) {
        if (input == null || input.length() == 0) return "";
        String value = input;
        value = value.replaceAll(
                "(?is)-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----",
                "[PRIVATE_KEY_REDACTED]");
        value = value.replaceAll(
                "(?i)([a-z][a-z0-9+.-]*://)[^/@\\s]+@",
                "$1[REDACTED]@");
        value = value.replaceAll(
                "(?i)\\b(?:vmess|vless|trojan|ss|socks5?|hysteria2|tuic|wireguard)://\\S+",
                "[CONFIG_REDACTED]");
        value = value.replaceAll(
                "(?i)(\\x22?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?token|client[_-]?secret|private[_-]?key|token|secret|password|uuid|authorization|cookie)\\x22?\\s*[:=]\\s*)(?:\\x22[^\\x22]*\\x22|'[^']*'|Bearer\\s+[A-Za-z0-9._~+/=-]+|[^\\s,;}\\]]+)",
                "$1[REDACTED]");
        value = value.replaceAll(
                "(?i)\\bBearer\\s+[A-Za-z0-9._~+/=-]+",
                "Bearer [REDACTED]");
        value = value.replaceAll(
                "\\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\\b",
                "[TOKEN_REDACTED]");
        value = value.replaceAll(
                "(?i)([?&](?:key|token|auth|password|uuid)=)[^&#\\s]+",
                "$1[REDACTED]");
        value = value.replaceAll(
                "(?i)\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b",
                "[ID_REDACTED]");
        return value;
    }

    private static String clip(String value, int maximum) {
        if (value == null) return "";
        String safe = redactSensitive(value).replace('\n', ' ').replace('\r', ' ').trim();
        return safe.length() > maximum ? safe.substring(0, maximum) : safe;
    }

    private static void closeQuietly(java.io.Closeable closeable) {
        try {
            if (closeable != null) closeable.close();
        } catch (Throwable ignored) {
            // Best-effort cleanup.
        }
    }

    private static long readSeen(Context app) {
        BufferedReader reader = null;
        try {
            AtomicFile atomic = new AtomicFile(new File(app.getFilesDir(), SEEN_FILE));
            reader = new BufferedReader(new InputStreamReader(atomic.openRead(), "UTF-8"));
            String value = reader.readLine();
            return value == null ? 0L : Long.parseLong(value.trim());
        } catch (Throwable ignored) {
            return 0L;
        } finally {
            closeQuietly(reader);
        }
    }

    private static void writeSeen(Context app, long timestamp) {
        AtomicFile atomic = new AtomicFile(new File(app.getFilesDir(), SEEN_FILE));
        FileOutputStream output = null;
        try {
            output = atomic.startWrite();
            output.write(String.valueOf(timestamp).getBytes("UTF-8"));
            output.getFD().sync();
            atomic.finishWrite(output);
            output = null;
        } catch (Throwable ignored) {
            if (output != null) {
                try {
                    atomic.failWrite(output);
                } catch (Throwable ignoredAgain) {
                    // A failed cursor write may cause a duplicate report, never a lost crash.
                }
            }
        }
    }

    /**
     * The Java crash recorded by the previous run, as report lines (CRASH-JAVA1 ...), or "".
     * The file is deleted once read, so each crash is reported once.
     */
    public static synchronized String takeLastCrash(Context context) {
        try {
            AtomicFile atomic = new AtomicFile(new File(appCtx(context).getFilesDir(), CRASH_FILE));
            StringBuilder raw = new StringBuilder();
            BufferedReader reader = null;
            try {
                reader = new BufferedReader(new InputStreamReader(atomic.openRead(), "UTF-8"));
                String line;
                int count = 0;
                while ((line = reader.readLine()) != null && count++ < 400) {
                    raw.append(line).append('\n');
                }
            } finally {
                closeQuietly(reader);
            }
            atomic.delete();
            return digest(raw.toString());
        } catch (Throwable ignored) {
            return "";
        }
    }

    /** First stack frames and the "Caused by" chain, one report line each (maximum 16). */
    private static String digest(String text) {
        List<String> output = new ArrayList<String>();
        String[] lines = text.split("\\n");
        int frames = 0;
        int caused = 0;
        for (int index = 0; index < lines.length && output.size() < 16; index++) {
            String line = lines[index].trim();
            if (line.length() == 0) continue;
            if (index == 0) {
                output.add(line);
                continue;
            }
            if (line.startsWith("at ")) {
                if (frames < (caused == 0 ? 6 : 4)) {
                    output.add(line);
                    frames++;
                }
                continue;
            }
            if (line.startsWith("Caused by:")) {
                if (caused >= 3) continue;
                caused++;
                frames = 0;
                output.add(line);
                continue;
            }
            if (line.startsWith("...")) continue;
            if (frames == 0 && caused == 0) output.add(line);
        }
        StringBuilder report = new StringBuilder();
        for (int index = 0; index < output.size(); index++) {
            report.append("CRASH-JAVA").append(index + 1).append(' ')
                    .append(clip(output.get(index), 260)).append('\n');
        }
        return report.toString();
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

    /** Normal ends (user swiped the app away, app updated itself) are not interesting. */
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
     * Why did the app's recent processes die? (Android 11+) Report lines "PROC-EXIT1 ...", or "".
     * All records still retained by Android's bounded history ring are examined; only the newest
     * five abnormal exits are expanded into report lines.
     */
    @android.annotation.TargetApi(30)
    public static synchronized String lastExits(Context context) {
        if (Build.VERSION.SDK_INT < 30 || context == null) return "";
        StringBuilder report = new StringBuilder();
        try {
            ActivityManager manager = (ActivityManager) appCtx(context)
                    .getSystemService(Context.ACTIVITY_SERVICE);
            if (manager == null) return "";
            List<ApplicationExitInfo> exits =
                    manager.getHistoricalProcessExitReasons(null, 0, 0);
            if (exits == null || exits.isEmpty()) return "";

            Context app = appCtx(context);
            long seen = readSeen(app);
            long newest = seen;
            long now = System.currentTimeMillis();
            int shown = 0;

            for (ApplicationExitInfo exit : exits) {
                long timestamp = exit.getTimestamp();
                if (timestamp > newest) newest = timestamp;
                if (shown >= 5 || timestamp <= seen) continue;

                int reason = exit.getReason();
                long ageMinutes = Math.max(0L, (now - timestamp) / 60000L);
                if (ageMinutes > 24 * 60 || !interesting(reason)) continue;

                shown++;
                StringBuilder line = new StringBuilder();
                line.append("PROC-EXIT").append(shown).append(' ').append(reasonName(reason))
                        .append(" • ").append(ageMinutes).append(" min ago • proc=")
                        .append(exit.getProcessName())
                        .append(" • status=").append(exit.getStatus())
                        .append(" • imp=").append(exit.getImportance())
                        .append(" • rss=").append(exit.getRss() / 1024L).append("MB");
                String description = exit.getDescription();
                if (description != null && description.length() > 0) {
                    line.append(" • ").append(description);
                }
                report.append(clip(line.toString(), 280)).append('\n');

                if (reason == 5) {
                    nativeHints(report, exit, shown);
                } else if (reason == 6) {
                    anrHints(report, exit, shown);
                }
            }
            if (newest > seen) writeSeen(app, newest);
        } catch (Throwable error) {
            report.append("PROC-EXIT0 ").append(clip(String.valueOf(error), 200)).append('\n');
        }
        return report.toString();
    }

    /**
     * Native crash traces are binary tombstones. Only a bounded set of readable diagnostic
     * fragments is returned, and every fragment is redacted by clip().
     */
    @android.annotation.TargetApi(30)
    private static void nativeHints(StringBuilder report, ApplicationExitInfo info, int index) {
        InputStream input = null;
        try {
            input = info.getTraceInputStream();
            if (input == null) return;
            byte[] buffer = new byte[MAX_NATIVE_TRACE_BYTES];
            int length = 0;
            int read;
            while (length < buffer.length
                    && (read = input.read(buffer, length, buffer.length - length)) > 0) {
                length += read;
            }

            LinkedHashSet<String> fragments = new LinkedHashSet<String>();
            StringBuilder current = new StringBuilder();
            for (int position = 0; position <= length && fragments.size() < 40; position++) {
                int value = position < length ? (buffer[position] & 0xff) : 0;
                if (value >= 32 && value < 127) {
                    current.append((char) value);
                    continue;
                }
                if (current.length() >= 8) {
                    String fragment = current.toString();
                    String lower = fragment.toLowerCase(Locale.US);
                    if (lower.contains(".so") || lower.contains("panic") || lower.contains("fatal")
                            || lower.contains("abort") || lower.contains("sig")
                            || lower.contains("runtime") || lower.contains("goroutine")
                            || lower.contains("gojni") || lower.contains("xray")
                            || lower.contains("v2ray") || lower.contains("tun")) {
                        fragments.add(fragment);
                    }
                }
                current.setLength(0);
            }

            int count = 0;
            for (String fragment : fragments) {
                if (count >= 8) break;
                count++;
                report.append("PROC-EXIT").append(index).append("-NATIVE").append(count).append(' ')
                        .append(clip(fragment, 220)).append('\n');
            }
        } catch (Throwable ignored) {
            // The main exit line was already recorded.
        } finally {
            closeQuietly(input);
        }
    }

    /** ANR traces are text; the main-thread stack shows what the app was waiting on. */
    @android.annotation.TargetApi(30)
    private static void anrHints(StringBuilder report, ApplicationExitInfo info, int index) {
        BufferedReader reader = null;
        try {
            InputStream input = info.getTraceInputStream();
            if (input == null) return;
            reader = new BufferedReader(new InputStreamReader(input, "UTF-8"));
            String line;
            int lines = 0;
            int shown = 0;
            boolean inMain = false;
            while ((line = reader.readLine()) != null && lines++ < 6000) {
                if (!inMain) {
                    if (line.startsWith("\"main\" prio=")) inMain = true;
                    continue;
                }
                String value = line.trim();
                if (value.length() == 0) break;
                shown++;
                report.append("PROC-EXIT").append(index).append("-ANR").append(shown).append(' ')
                        .append(clip(value, 220)).append('\n');
                if (shown >= 10) break;
            }
        } catch (Throwable ignored) {
            // The main exit line was already recorded.
        } finally {
            closeQuietly(reader);
        }
    }
}
