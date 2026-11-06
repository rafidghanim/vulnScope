package com.vulnscope.util;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Collection;

/**
 * Converts raw secret-like values into masked display text and irreversible SHA-256 identifiers.
 * Raw input is accepted only transiently by these methods and is never retained by the object.
 */
public final class SecretRedactor {
    /** Retains a small prefix/suffix and replaces the remaining value with asterisks. */
    public String mask(String secret) {
        if (secret == null || secret.isEmpty()) return "********";
        int visible = secret.length() < 12 ? Math.min(2, secret.length() / 2) : Math.min(4, secret.length() / 3);
        if (visible == 0) return "********";
        int hidden = Math.max(4, secret.length() - visible * 2);
        return secret.substring(0, visible) + "*".repeat(hidden) + secret.substring(secret.length() - visible);
    }

    /** Returns a lowercase hexadecimal SHA-256 digest for deduplication, not display. */
    public String fingerprint(String secret) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(secret.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is unavailable", impossible);
        }
    }

    public String sanitizedSnippet(String content, int start, int end, String secret) {
        return sanitizedSnippet(content, start, end, java.util.List.of(secret));
    }

    /** Masks every candidate known in the surrounding context before it can enter persistent state. */
    public String sanitizedSnippet(String content, int start, int end, Collection<String> secrets) {
        int left = Math.max(0, start - 80);
        int right = Math.min(content.length(), end + 80);
        String snippet = content.substring(left, right);
        if (secrets != null) {
            for (String secret : secrets) {
                if (secret != null && !secret.isBlank()) snippet = snippet.replace(secret, mask(secret));
            }
        }
        snippet = snippet.replaceAll("[\\r\\n]+", " ").trim();
        return EvidenceSanitizer.mask(snippet);
    }
}
