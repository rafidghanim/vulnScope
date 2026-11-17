package com.vulnscope.service;

import com.vulnscope.model.ContentSourceType;
import com.vulnscope.model.PatternMatch;
import com.vulnscope.util.EntropyUtil;
import java.util.Locale;
import java.util.Set;

/**
 * Scores a pattern match using identifier, quoting, length, source, entropy, and placeholder
 * context. Entropy adjusts a regex-produced match and never creates a candidate by itself.
 */
public class SecretConfidenceCalculator {
    private static final Set<String> PLACEHOLDERS = Set.of("your_api_key", "insert_api_key", "change_me", "example123", "dummy_key", "test_key", "sample_token");
    /** Returns a heuristic score clamped to the inclusive range 0–100. */
    public double calculate(PatternMatch match, ContentSourceType sourceType, String nearbyText) {
        String secret = match.getRawValue();
        String normalized = secret.toLowerCase(Locale.ROOT);
        String context = nearbyText == null ? "" : nearbyText.toLowerCase(Locale.ROOT);
        double score = 10;
        if (match.getIdentifier() != null && !match.getIdentifier().isBlank()) score += 35;
        if (match.isQuoted()) score += 20;
        if (secret.length() >= 16) score += 15;
        if (sourceType == ContentSourceType.JAVASCRIPT || sourceType == ContentSourceType.JSON
                || sourceType == ContentSourceType.CONFIGURATION || sourceType == ContentSourceType.SOURCE_MAP) score += 10;
        if (EntropyUtil.shannonEntropy(secret) >= 3.2) score += 10;
        if (PLACEHOLDERS.contains(normalized) || normalized.matches("x{6,}")) score -= 30;
        if (context.matches("(?s).*(example|sample|dummy|placeholder|test fixture|not[-_ ]?real).*$")) score -= 20;
        return Math.max(0, Math.min(100, score));
    }
}
