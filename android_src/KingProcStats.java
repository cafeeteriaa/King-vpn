package com.kingvpn.king_vpn;

/**
 * Pure parsers for the process's own CPU, RAM, thread and file-descriptor counters. No Android objects, no I/O:
 * callers read the files and pass the text in. Every invalid input returns -1 so that a
 * failed read is never mistaken for a valid zero measurement.
 *
 * CPU: /proc/self/stat fields 14 (utime) and 15 (stime), in clock ticks. The comm field
 * (2) may contain spaces and parentheses, so parsing starts after the LAST ')'.
 * RAM: /proc/self/status line "VmRSS:  <n> kB". This is resident set size, one of the
 * two RAM indicators; the native heap (Debug.getNativeHeapAllocatedSize) is separate and
 * is not parsed here.
 */
public final class KingProcStats {
    /** Returned for any input that cannot be parsed as a valid measurement. */
    public static final long INVALID = -1L;

    private KingProcStats() {}

    /** Returns utime + stime in clock ticks, or INVALID. */
    public static long cpuTicks(String procStat) {
        if (procStat == null) return INVALID;
        int close = procStat.lastIndexOf(')');
        if (close < 0 || close + 2 > procStat.length()) return INVALID;
        String[] tokens = procStat.substring(close + 2).trim().split(" +");
        // After ')' the first token is field 3 (state); utime is field 14 -> index 11,
        // stime is field 15 -> index 12.
        if (tokens.length < 13) return INVALID;
        long utime = parseNonNegative(tokens[11]);
        long stime = parseNonNegative(tokens[12]);
        if (utime == INVALID || stime == INVALID) return INVALID;
        // Do not allow a valid-looking negative counter after signed-long overflow.
        if (utime > Long.MAX_VALUE - stime) return INVALID;
        return utime + stime;
    }

    /** Returns the process thread count from /proc/self/status, or INVALID. */
    public static long threadCount(String procStatus) {
        return statusLong(procStatus, "Threads:");
    }

    /** Counts numeric entries under /proc/self/fd. A null or malformed listing is INVALID. */
    public static long openFdCount(String[] names) {
        if (names == null) return INVALID;
        long count = 0L;
        for (String name : names) {
            if (name == null || name.isEmpty()) return INVALID;
            for (int i = 0; i < name.length(); i++) {
                char c = name.charAt(i);
                if (c < '0' || c > '9') return INVALID;
            }
            count++;
        }
        return count;
    }

    private static long statusLong(String procStatus, String key) {
        if (procStatus == null) return INVALID;
        for (String line : procStatus.split("\\n")) {
            if (!line.startsWith(key)) continue;
            return parseNonNegative(line.substring(key.length()).trim());
        }
        return INVALID;
    }

    /** Returns VmRSS in kB, or INVALID when the line is missing or malformed. */
    public static long vmRssKb(String procStatus) { return statusKb(procStatus, "VmRSS:"); }
    /** Returns virtual address-space size (VmSize) in kB. */
    public static long vmSizeKb(String procStatus) { return statusKb(procStatus, "VmSize:"); }
    /** Returns peak resident set size (VmHWM) in kB. */
    public static long vmPeakRssKb(String procStatus) { return statusKb(procStatus, "VmHWM:"); }
    /** Returns swapped process memory (VmSwap) in kB. */
    public static long vmSwapKb(String procStatus) { return statusKb(procStatus, "VmSwap:"); }

    private static long statusKb(String procStatus, String key) {
        if (procStatus == null) return INVALID;
        for (String line : procStatus.split("\\n")) {
            if (!line.startsWith(key)) continue;
            String rest = line.substring(key.length()).trim();
            if (!rest.endsWith(" kB")) return INVALID;
            return parseNonNegative(rest.substring(0, rest.length() - 3).trim());
        }
        return INVALID;
    }

    /**
     * CPU percent of one core between two tick samples over a wall-clock interval.
     * Returns INVALID when either sample is invalid, the interval is not positive, or the
     * counter went backwards (process restart or counter reset).
     */
    public static double cpuPercent(long prevTicks, long nowTicks, long elapsedMs, long ticksPerSecond) {
        if (prevTicks < 0 || nowTicks < 0 || elapsedMs <= 0 || ticksPerSecond <= 0) return INVALID;
        if (nowTicks < prevTicks) return INVALID;
        double cpuSeconds = (nowTicks - prevTicks) / (double) ticksPerSecond;
        return cpuSeconds * 100.0 / (elapsedMs / 1000.0);
    }

    private static long parseNonNegative(String token) {
        if (token == null || token.isEmpty()) return INVALID;
        for (int i = 0; i < token.length(); i++) {
            char c = token.charAt(i);
            if (c < '0' || c > '9') return INVALID;
        }
        try {
            return Long.parseLong(token);
        } catch (NumberFormatException overflow) {
            return INVALID;
        }
    }
}
