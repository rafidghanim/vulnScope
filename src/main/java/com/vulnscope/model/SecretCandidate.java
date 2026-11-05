package com.vulnscope.model;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;

/** Persistable secret observation containing only masked and irreversible data. */
/**
 * Sanitized, persistable secret-like observation.
 *
 * <p>Only a masked display value and irreversible SHA-256 fingerprint are retained. Source URLs,
 * line/column location, scan ID, and origin preserve attribution. This class must never acquire a
 * raw-secret field, and its string representation contains sanitized data only.</p>
 */
public class SecretCandidate {
    private String scanId;
    private URI origin;
    private String patternId;
    private String patternName;
    private Severity severity;
    private String identifier;
    private String maskedValue;
    private String fingerprint;
    private URI sourceUrl;
    private List<URI> sourceUrls = new ArrayList<>();
    private ContentSourceType sourceType;
    private Integer lineNumber;
    private Integer column;
    private double confidence;
    private String sanitizedSnippet;
    public String getScanId() { return scanId; }
    public void setScanId(String value) { scanId = value; }
    public URI getOrigin() { return origin; }
    public void setOrigin(URI value) { origin = value; }
    public String getPatternId() { return patternId; }
    public void setPatternId(String value) { patternId = value; }
    public String getPatternName() { return patternName; }
    public void setPatternName(String value) { patternName = value; }
    public Severity getSeverity() { return severity; }
    public void setSeverity(Severity value) { severity = value; }
    public String getIdentifier() { return identifier; }
    public void setIdentifier(String value) { identifier = value; }
    public String getMaskedValue() { return maskedValue; }
    public void setMaskedValue(String value) { maskedValue = value; }
    public String getFingerprint() { return fingerprint; }
    public void setFingerprint(String value) { fingerprint = value; }
    public URI getSourceUrl() { return sourceUrl; }
    public void setSourceUrl(URI value) { sourceUrl = value; }
    public List<URI> getSourceUrls() { return sourceUrls == null ? List.of() : sourceUrls; }
    public void setSourceUrls(List<URI> value) { sourceUrls = value == null ? new ArrayList<>() : new ArrayList<>(value); }
    public ContentSourceType getSourceType() { return sourceType; }
    public void setSourceType(ContentSourceType value) { sourceType = value; }
    public Integer getLineNumber() { return lineNumber; }
    public void setLineNumber(Integer value) { lineNumber = value; }
    public Integer getColumn() { return column; }
    public void setColumn(Integer value) { column = value; }
    public double getConfidence() { return confidence; }
    public void setConfidence(double value) { confidence = Math.max(0, Math.min(100, value)); }
    public String getSanitizedSnippet() { return sanitizedSnippet; }
    public void setSanitizedSnippet(String value) { sanitizedSnippet = value; }
    @Override public String toString() {
        return "SecretCandidate{pattern=" + patternId + ", identifier=" + identifier + ", value=" + maskedValue
                + ", source=" + sourceUrl + ", confidence=" + confidence + "}";
    }
}
