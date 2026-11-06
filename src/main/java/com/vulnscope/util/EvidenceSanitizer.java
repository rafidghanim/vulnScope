package com.vulnscope.util;

/** Masks credential-like assignments and cookie values before evidence leaves analysis code. */
public final class EvidenceSanitizer {
    private EvidenceSanitizer() { }

    public static String mask(String value) {
        if (value == null) return "";
        String limited = value.length() > 240 ? value.substring(0, 240) + "…" : value;
        limited = limited.replaceAll("(?i)(password|passwd|secret|api[_-]?key|token)\\s*[:=]\\s*([^\\s;\"']+)", "$1=********");
        return limited.replaceAll("(?i)(set-cookie:\\s*)?([A-Za-z0-9_.-]+)=([^;\\s]+)", "$2=********");
    }

    public static String cookieNameAndAttributes(String cookie) {
        if (cookie == null) return "";
        String[] parts = cookie.split(";");
        String name = parts[0].split("=", 2)[0].trim();
        StringBuilder result = new StringBuilder(name).append("=********");
        for (int i = 1; i < parts.length; i++) result.append(';').append(parts[i].trim());
        return result.toString();
    }
}
