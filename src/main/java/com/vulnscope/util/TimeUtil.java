package com.vulnscope.util;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

/** Formats scan timestamps and elapsed durations for UI and text reports. */
public final class TimeUtil {
    private static final DateTimeFormatter DISPLAY = DateTimeFormatter.ofPattern("dd MMM yyyy, HH:mm:ss");
    private TimeUtil() { }
    public static String format(LocalDateTime value) { return value == null ? "—" : DISPLAY.format(value); }
    public static String duration(long millis) { return String.format("%.2f sec", millis / 1000.0); }
}
