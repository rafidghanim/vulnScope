package com.vulnscope.scanner;

import com.vulnscope.model.ContentSource;
import com.vulnscope.model.PatternMatch;
import com.vulnscope.model.SecretPatternDefinition;
import com.vulnscope.repository.SecretPatternRepository;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.concurrent.TimeUnit;

/**
 * Evaluates repository-precompiled secret regexes with per-pattern time and result limits.
 *
 * <p>The matcher temporarily returns raw candidate values in {@code PatternMatch}; it neither
 * logs nor persists those values. {@code SecretExposureScanner} is responsible for immediate
 * masking and fingerprinting.</p>
 */
public class RegexSecretPatternMatcher implements ContentPatternMatcher {
    private static final Logger LOGGER = Logger.getLogger(RegexSecretPatternMatcher.class.getName());
    private static final int MAX_MATCHES_PER_PATTERN = 100;
    private static final long MAX_PATTERN_NANOS = TimeUnit.SECONDS.toNanos(1);
    private final SecretPatternRepository repository;
    public RegexSecretPatternMatcher(SecretPatternRepository repository) { this.repository = repository; }

    @Override public List<PatternMatch> scan(String content, ContentSource source) {
        if (content == null || content.isBlank()) return List.of();
        List<PatternMatch> matches = new ArrayList<>();
        for (SecretPatternDefinition definition : repository.getPatterns()) {
            if (Thread.currentThread().isInterrupted()) break;
            try {
                Matcher matcher = definition.getCompiledPattern().matcher(new GuardedCharSequence(content, MAX_PATTERN_NANOS));
                int count = 0;
                while (!Thread.currentThread().isInterrupted() && matcher.find() && count++ < MAX_MATCHES_PER_PATTERN) {
                    String secret = matcher.group(definition.getSecretGroup());
                    if (secret == null || secret.isBlank()) continue;
                    String identifier = definition.getIdentifierGroup() == 0 ? definition.getName() : matcher.group(definition.getIdentifierGroup());
                    String whole = matcher.group();
                    boolean quoted = whole.contains("\"") || whole.contains("'");
                    matches.add(new PatternMatch(definition, identifier, secret,
                            matcher.start(definition.getSecretGroup()), matcher.end(definition.getSecretGroup()), quoted));
                }
            } catch (RegexEvaluationAborted ex) {
                LOGGER.warning("Secret pattern stopped safely: " + definition.getId() + " (timeout or cancellation)");
            } catch (RuntimeException ex) {
                LOGGER.log(Level.WARNING, "Secret pattern failed safely: " + definition.getId(), ex);
            }
        }
        return matches;
    }

    /** Cooperative guard around java.util.regex input, including catastrophic-backtracking cases. */
    private static final class GuardedCharSequence implements CharSequence {
        private final String content;
        private final long deadline;
        private int reads;
        private GuardedCharSequence(String content, long maximumNanos) {
            this.content = content;
            this.deadline = System.nanoTime() + maximumNanos;
        }
        @Override public int length() { return content.length(); }
        @Override public char charAt(int index) {
            if (Thread.currentThread().isInterrupted() || ((++reads & 1023) == 0 && System.nanoTime() > deadline)) {
                throw new RegexEvaluationAborted();
            }
            return content.charAt(index);
        }
        @Override public CharSequence subSequence(int start, int end) { return content.subSequence(start, end); }
        @Override public String toString() { return content; }
    }

    private static final class RegexEvaluationAborted extends RuntimeException {
        private RegexEvaluationAborted() { super(null, null, false, false); }
    }
}
