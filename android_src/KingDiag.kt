package com.kingvpn.king_vpn

import android.annotation.TargetApi
import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import android.os.Build
import android.os.Process
import android.util.AtomicFile
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.PrintWriter
import java.io.Writer
import java.nio.charset.StandardCharsets
import java.text.SimpleDateFormat
import java.util.Date
import java.util.LinkedHashSet
import java.util.Locale
import java.util.regex.Pattern

/**
 * Bounded, privacy-aware process diagnostics for KING VPN.
 *
 * The recorder is deliberately best-effort: a diagnostic failure must never
 * replace, swallow, or delay Android's original uncaught-exception handling.
 * All persistent files live in the app-private files directory.
 */
object KingDiag {
    private const val CRASH_FILE = "king_last_crash.txt"
    private const val SEEN_FILE = "king_diag_seen.txt"

    private const val MAX_CRASH_CHARS = 8 * 1024
    private const val MAX_CRASH_READ_BYTES = 12 * 1024
    private const val MAX_NATIVE_TRACE_BYTES = 160 * 1024
    private const val MAX_ANR_TRACE_BYTES = 256 * 1024
    private const val MAX_EXIT_RECORDS = 12
    private const val MAX_REPORTED_EXITS = 5

    private val INSTALL_LOCK = Any()
    private val CRASH_LOCK = Any()
    private val EXIT_LOCK = Any()

    @Volatile
    private var installed = false

    private val SECRET_ASSIGNMENT = Pattern.compile(
        "(?i)(api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|" +
            "token|secret|uuid|password|authorization)" +
            "\\s*[:=]\\s*[^\\s,;]+"
    )
    private val BEARER_SECRET = Pattern.compile(
        "(?i)\\bBearer\\s+[A-Za-z0-9._~+/=-]{8,}"
    )
    private val URL_CREDENTIALS = Pattern.compile(
        "(?i)https?://[^/\\s:@]+:[^@\\s]+@"
    )
    private val CONFIG_URI = Pattern.compile(
        "(?i)\\b(?:vmess|vless|trojan|ss|hy2|hysteria2|socks5?)://[^\\s]+"
    )
    private val PRIVATE_KEY_BLOCK = Pattern.compile(
        "-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----[\\s\\S]*?-----END \\1-----"
    )
    private val PRIVATE_KEY_HEADER = Pattern.compile(
        "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
    )

    private fun appContext(context: Context?): Context? {
        if (context == null) return null
        val application = context.applicationContext
        return application ?: context
    }

    /**
     * Installs one process-wide handler. The installed flag is set only after
     * the handler is actually registered, so a transient failure can retry.
     */
    @JvmStatic
    fun install(context: Context?) {
        synchronized(INSTALL_LOCK) {
            if (installed) return
            try {
                val app = appContext(context) ?: return
                val previous = Thread.getDefaultUncaughtExceptionHandler()
                val recorder = Thread.UncaughtExceptionHandler { thread, error ->
                    try {
                        recordCrash(app, thread, error)
                    } catch (_: Throwable) {
                        // Diagnostics must never hide the original crash.
                    }

                    if (previous != null) {
                        previous.uncaughtException(thread, error)
                    } else {
                        // Preserve fatal process termination if Android has not
                        // installed a previous default handler.
                        Process.killProcess(Process.myPid())
                        System.exit(10)
                    }
                }
                Thread.setDefaultUncaughtExceptionHandler(recorder)
                installed = true
            } catch (_: Throwable) {
                // App startup must remain independent of diagnostics.
            }
        }
    }

    private fun processName(): String {
        return try {
            FileInputStream("/proc/self/cmdline").use { input ->
                val raw = String(readBounded(input, 256), StandardCharsets.UTF_8)
                val end = raw.indexOf('\u0000')
                if (end >= 0) raw.substring(0, end) else raw
            }
        } catch (_: Throwable) {
            "?"
        }
    }

    private fun recordCrash(app: Context, thread: Thread?, error: Throwable) {
        val bounded = BoundedWriter(MAX_CRASH_CHARS)
        val writer = PrintWriter(bounded)
        val timestamp = SimpleDateFormat(
            "yyyy-MM-dd HH:mm:ss",
            Locale.US
        ).format(Date())

        writer.println(
            timestamp +
                " proc=" + processName() +
                " thread=" + (thread?.name ?: "?")
        )
        error.printStackTrace(writer)
        writer.flush()

        val bytes = bounded.value().toByteArray(StandardCharsets.UTF_8)
        synchronized(CRASH_LOCK) {
            writeAtomic(AtomicFile(File(app.filesDir, CRASH_FILE)), bytes)
        }
    }

    /** Writes a complete replacement atomically, including an fsync. */
    private fun writeAtomic(file: AtomicFile, bytes: ByteArray) {
        val output = file.startWrite()
        try {
            output.write(bytes)
            output.fd.sync()
            file.finishWrite(output)
        } catch (error: Throwable) {
            try {
                file.failWrite(output)
            } catch (_: Throwable) {
                // Preserve the original write failure.
            }
            throw error
        }
    }

    private fun redact(value: String?): String {
        if (value.isNullOrEmpty()) return ""
        var safe = URL_CREDENTIALS.matcher(value).replaceAll("https://[REDACTED]@")
        safe = CONFIG_URI.matcher(safe).replaceAll("[CONFIG-URI-REDACTED]")
        safe = BEARER_SECRET.matcher(safe).replaceAll("Bearer [REDACTED]")
        safe = SECRET_ASSIGNMENT.matcher(safe).replaceAll("\\$1=[REDACTED]")
        safe = PRIVATE_KEY_BLOCK.matcher(safe).replaceAll("[PRIVATE-KEY-REDACTED]")
        safe = PRIVATE_KEY_HEADER.matcher(safe).replaceAll("[PRIVATE-KEY-REDACTED]")
        return safe
    }

    private fun clip(value: String?, maximum: Int): String {
        if (value == null) return ""
        val safe = redact(value)
        val normalized = StringBuilder(minOf(safe.length, maximum))
        for (character in safe) {
            if (normalized.length >= maximum) break
            when {
                character == '\\n' || character == '\\r' || character == '\\t' ->
                    normalized.append(' ')
                character >= ' ' && character != '\\u007f' ->
                    normalized.append(character)
            }
        }
        return normalized.toString().trim()
    }

    private fun readBounded(input: java.io.InputStream, maximumBytes: Int): ByteArray {
        val output = ByteArrayOutputStream(minOf(maximumBytes, 8192))
        val buffer = ByteArray(4096)
        var total = 0
        while (total < maximumBytes) {
            val count = input.read(buffer, 0, minOf(buffer.size, maximumBytes - total))
            if (count <= 0) break
            output.write(buffer, 0, count)
            total += count
        }
        return output.toByteArray()
    }

    private fun readSeen(app: Context): Long {
        return try {
            val file = AtomicFile(File(app.filesDir, SEEN_FILE))
            file.openRead().use { input ->
                val value = String(readBounded(input, 64), StandardCharsets.UTF_8).trim()
                value.toLongOrNull() ?: 0L
            }
        } catch (_: Throwable) {
            0L
        }
    }

    private fun writeSeen(app: Context, timestamp: Long) {
        try {
            val file = AtomicFile(File(app.filesDir, SEEN_FILE))
            writeAtomic(file, timestamp.toString().toByteArray(StandardCharsets.UTF_8))
        } catch (_: Throwable) {
            // If persistence fails, a duplicate diagnostic is safer than data loss.
        }
    }

    /**
     * Returns the previous Java crash once. The crash file is removed only
     * after it has been read successfully.
     */
    @JvmStatic
    fun takeLastCrash(context: Context?): String {
        val app = appContext(context) ?: return ""
        synchronized(CRASH_LOCK) {
            val file = AtomicFile(File(app.filesDir, CRASH_FILE))
            return try {
                val raw = file.openRead().use { input ->
                    String(readBounded(input, MAX_CRASH_READ_BYTES), StandardCharsets.UTF_8)
                }
                val report = digest(raw)
                file.delete()
                report
            } catch (_: Throwable) {
                ""
            }
        }
    }

    /** First stack frames and a bounded "Caused by" chain. */
    private fun digest(text: String): String {
        val lines = mutableListOf<String>()
        val source = text.split(Regex("\\r?\\n"))
        var frames = 0
        var causes = 0

        for ((index, raw) in source.withIndex()) {
            if (lines.size >= 16) break
            val line = raw.trim()
            if (line.isEmpty()) continue

            if (index == 0) {
                lines.add(line)
                continue
            }
            if (line.startsWith("at ")) {
                val frameLimit = if (causes == 0) 6 else 4
                if (frames < frameLimit) {
                    lines.add(line)
                    frames++
                }
                continue
            }
            if (line.startsWith("Caused by:")) {
                if (causes >= 3) continue
                causes++
                frames = 0
                lines.add(line)
                continue
            }
            if (line.startsWith("...")) continue
            if (frames == 0 && causes == 0) lines.add(line)
        }

        return buildString {
            lines.forEachIndexed { index, line ->
                append("CRASH-JAVA")
                    .append(index + 1)
                    .append(' ')
                    .append(clip(line, 260))
                    .append('\\n')
            }
        }
    }

    private fun reasonName(reason: Int): String = when (reason) {
        1 -> "EXIT_SELF"
        2 -> "SIGNALED"
        3 -> "LOW_MEMORY"
        4 -> "CRASH"
        5 -> "CRASH_NATIVE"
        6 -> "ANR"
        7 -> "INITIALIZATION_FAILURE"
        8 -> "PERMISSION_CHANGE"
        9 -> "EXCESSIVE_RESOURCE_USAGE"
        10 -> "USER_REQUESTED"
        11 -> "USER_STOPPED"
        12 -> "DEPENDENCY_DIED"
        13 -> "OTHER"
        14 -> "FREEZER"
        15 -> "PACKAGE_STATE_CHANGE"
        16 -> "PACKAGE_UPDATED"
        else -> "UNKNOWN($reason)"
    }

    /** Normal user exits and expected package transitions are intentionally ignored. */
    private fun interesting(reason: Int): Boolean = when (reason) {
        2, 3, 4, 5, 6, 7, 9, 12, 13, 14 -> true
        else -> false
    }

    /**
     * Returns recent abnormal process exits on Android 11+. All trace reads
     * are byte-bounded, results are capped, and duplicate reads are serialized.
     */
    @JvmStatic
    @TargetApi(30)
    fun lastExits(context: Context?): String {
        if (Build.VERSION.SDK_INT < 30) return ""
        val app = appContext(context) ?: return ""

        synchronized(EXIT_LOCK) {
            val output = StringBuilder()
            try {
                val manager = app.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
                    ?: return ""
                val records = manager.getHistoricalProcessExitReasons(null, 0, MAX_EXIT_RECORDS)
                if (records.isNullOrEmpty()) return ""

                val ordered = records.sortedByDescending { it.timestamp }
                val seen = readSeen(app)
                var newestProcessed = seen
                val now = System.currentTimeMillis()
                var shown = 0

                for (info in ordered) {
                    val timestamp = info.timestamp
                    if (timestamp <= seen) continue
                    // Do not advance the persistent cursor past records omitted by the cap.
                    if (shown >= MAX_REPORTED_EXITS) break

                    val reason = info.reason
                    val ageMinutes = ((now - timestamp) / 60000L).coerceAtLeast(0L)
                    if (ageMinutes > 24L * 60L || !interesting(reason)) {
                        newestProcessed = maxOf(newestProcessed, timestamp)
                        continue
                    }

                    shown++
                    val line = StringBuilder()
                    line.append("PROC-EXIT").append(shown)
                        .append(' ').append(reasonName(reason))
                        .append(" \\u2022 ").append(ageMinutes).append(" min ago")
                        .append(" \\u2022 proc=").append(clip(info.processName, 100))
                        .append(" \\u2022 status=").append(info.status)
                        .append(" \\u2022 imp=").append(info.importance)
                        .append(" \\u2022 rss=").append(info.rss / (1024L * 1024L)).append("MB")

                    val description = info.description
                    if (!description.isNullOrEmpty()) {
                        line.append(" \\u2022 ").append(clip(description, 100))
                    }
                    output.append(clip(line.toString(), 280)).append('\\n')
                    newestProcessed = maxOf(newestProcessed, timestamp)

                    if (reason == 5) {
                        nativeHints(output, info, shown)
                    } else if (reason == 6) {
                        anrHints(output, info, shown)
                    }
                }

                if (newestProcessed > seen) writeSeen(app, newestProcessed)
            } catch (_: Throwable) {
                // Do not leak exception messages or allow diagnostics to affect the app.
                if (output.isEmpty()) output.append("PROC-EXIT0 diagnostics-unavailable\\n")
            }
            return output.toString()
        }
    }

    /** Extracts a few printable native-crash hints from a bounded tombstone. */
    @TargetApi(30)
    private fun nativeHints(output: StringBuilder, info: ApplicationExitInfo, index: Int) {
        try {
            val input = info.traceInputStream ?: return
            input.use {
                val bytes = readBounded(it, MAX_NATIVE_TRACE_BYTES)
                val candidates = LinkedHashSet<String>()
                val current = StringBuilder()

                for (position in 0..bytes.size) {
                    if (candidates.size >= 24) break
                    val value = if (position < bytes.size) bytes[position].toInt() and 0xff else 0
                    if (value in 32..126) {
                        if (current.length < 512) current.append(value.toChar())
                        continue
                    }

                    if (current.length >= 8) {
                        val candidate = current.toString()
                        val lower = candidate.lowercase(Locale.US)
                        if (listOf(
                                ".so", "panic", "fatal", "abort", "sig", "runtime",
                                "goroutine", "gojni", "xray", "v2ray", "tun"
                            ).any { token -> lower.contains(token) }
                        ) {
                            candidates.add(candidate)
                        }
                    }
                    current.setLength(0)
                }

                candidates.take(6).forEachIndexed { candidateIndex, candidate ->
                    output.append("PROC-EXIT").append(index)
                        .append("-NATIVE").append(candidateIndex + 1).append(' ')
                        .append(clip(candidate, 180)).append('\\n')
                }
            }
        } catch (_: Throwable) {
            // The main process-exit record is still useful.
        }
    }

    /** Reads only a bounded prefix of an ANR trace and reports main-thread frames. */
    @TargetApi(30)
    private fun anrHints(output: StringBuilder, info: ApplicationExitInfo, index: Int) {
        try {
            val input = info.traceInputStream ?: return
            input.use {
                val trace = String(readBounded(it, MAX_ANR_TRACE_BYTES), StandardCharsets.UTF_8)
                var inMain = false
                var shown = 0
                var inspected = 0

                for (line in trace.split(Regex("\\r?\\n"))) {
                    if (inspected++ >= 6000 || shown >= 10) break
                    if (!inMain) {
                        if (line.startsWith("\\"main\\" prio=")) inMain = true
                        continue
                    }

                    val trimmed = line.trim()
                    if (trimmed.isEmpty()) break
                    shown++
                    output.append("PROC-EXIT").append(index)
                        .append("-ANR").append(shown).append(' ')
                        .append(clip(trimmed, 180)).append('\\n')
                }
            }
        } catch (_: Throwable) {
            // The main process-exit record is still useful.
        }
    }

    /** Small writer that never retains more than the configured crash-text budget. */
    private class BoundedWriter(maximum: Int) : Writer() {
        private val limit = maximum.coerceAtLeast(1)
        private val buffer = StringBuilder(minOf(limit, 4096))
        private var truncated = false

        override fun write(chars: CharArray, offset: Int, length: Int) {
            if (length <= 0) return
            val accepted = minOf(limit - buffer.length, length)
            if (accepted > 0) buffer.append(chars, offset, accepted)
            if (accepted < length) truncated = true
        }

        override fun write(value: String, offset: Int, length: Int) {
            if (length <= 0) return
            val accepted = minOf(limit - buffer.length, length)
            if (accepted > 0) buffer.append(value, offset, offset + accepted)
            if (accepted < length) truncated = true
        }

        override fun flush() {
            // In-memory bounded writer.
        }

        override fun close() {
            // In-memory bounded writer.
        }

        fun value(): String {
            if (!truncated) return buffer.toString()
            val result = buffer.toString()
            val marker = "\\n[diagnostic stack truncated]"
            if (result.length + marker.length <= limit) return result + marker
            return result.take((limit - marker.length).coerceAtLeast(0)) + marker
        }
    }
}
