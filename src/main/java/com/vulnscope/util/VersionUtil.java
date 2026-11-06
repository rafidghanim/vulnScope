package com.vulnscope.util;

import java.util.ArrayList;
import java.util.List;

/**
 * Compares numeric dotted versions and evaluates simple comma-separated constraints.
 * Non-numeric suffixes are ignored; this is intentionally not a complete semantic-version or
 * distribution package-version implementation.
 */
public final class VersionUtil {
    private VersionUtil() { }

    /** Compares numeric dotted parts, treating missing parts as zero. */
    public static int compare(String left, String right) {
        List<Integer> a = parts(left);
        List<Integer> b = parts(right);
        int size = Math.max(a.size(), b.size());
        for (int i = 0; i < size; i++) {
            int av = i < a.size() ? a.get(i) : 0;
            int bv = i < b.size() ? b.get(i) : 0;
            int result = Integer.compare(av, bv);
            if (result != 0) return result;
        }
        return 0;
    }

    /** Evaluates all comma-separated {@code =}, {@code <}, {@code <=}, {@code >}, or {@code >=} constraints. */
    public static boolean matches(String version, String specification) {
        if (version == null || version.isBlank() || specification == null || specification.isBlank()) return false;
        for (String constraint : specification.split(",")) {
            String item = constraint.trim();
            String operator = item.startsWith("<=") || item.startsWith(">=") ? item.substring(0, 2)
                    : item.startsWith("<") || item.startsWith(">") || item.startsWith("=") ? item.substring(0, 1) : "=";
            String expected = item.substring(operator.equals("=") && !item.startsWith("=") ? 0 : operator.length()).trim();
            int comparison = compare(version, expected);
            boolean valid = switch (operator) {
                case "<" -> comparison < 0;
                case "<=" -> comparison <= 0;
                case ">" -> comparison > 0;
                case ">=" -> comparison >= 0;
                default -> comparison == 0;
            };
            if (!valid) return false;
        }
        return true;
    }

    private static List<Integer> parts(String version) {
        List<Integer> result = new ArrayList<>();
        for (String piece : version.trim().split("\\.")) {
            String digits = piece.replaceFirst("^(\\d+).*$", "$1");
            if (!digits.matches("\\d+")) result.add(0);
            else {
                try { result.add(Integer.parseInt(digits)); }
                catch (NumberFormatException ex) { result.add(Integer.MAX_VALUE); }
            }
        }
        return result;
    }
}
