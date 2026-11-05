package com.vulnscope.model;

/** Ephemeral regex result. Its raw value must be redacted immediately by the scanner. */
/**
 * Ephemeral regex match passed from a content matcher to the secret scanner.
 *
 * <p>This is the only domain object that temporarily carries a raw candidate value. It must not
 * be persisted, logged, or exposed to the GUI; {@link #toString()} is intentionally redacted.</p>
 */
public final class PatternMatch {
    private final SecretPatternDefinition definition;
    private final String identifier;
    private final String rawValue;
    private final int startOffset;
    private final int endOffset;
    private final boolean quoted;
    public PatternMatch(SecretPatternDefinition definition, String identifier, String rawValue,
                        int startOffset, int endOffset, boolean quoted) {
        this.definition = definition; this.identifier = identifier; this.rawValue = rawValue;
        this.startOffset = startOffset; this.endOffset = endOffset; this.quoted = quoted;
    }
    public SecretPatternDefinition getDefinition() { return definition; }
    public String getIdentifier() { return identifier; }
    public String getRawValue() { return rawValue; }
    public int getStartOffset() { return startOffset; }
    public int getEndOffset() { return endOffset; }
    public boolean isQuoted() { return quoted; }
    @Override public String toString() { return "PatternMatch{pattern=" + definition.getId() + ", identifier=" + identifier + ", value=<redacted>}"; }
}
