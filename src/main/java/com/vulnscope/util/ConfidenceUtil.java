package com.vulnscope.util;

/** Shared confidence clamping and user-facing classification helpers. */
public final class ConfidenceUtil {
    private ConfidenceUtil() { }
    public static double cap(double value) { return Math.max(0, Math.min(100, value)); }
    public static String classification(double value) {
        if (value >= 90) return "VERY HIGH CONFIDENCE";
        if (value >= 70) return "HIGH CONFIDENCE";
        if (value >= 40) return "MEDIUM CONFIDENCE";
        return "LOW CONFIDENCE";
    }
}
