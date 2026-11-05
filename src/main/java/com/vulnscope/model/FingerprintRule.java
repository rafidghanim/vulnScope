package com.vulnscope.model;

/** A regex rule selecting one response evidence source and optional version capture group. */
public class FingerprintRule {
    private FingerprintSource source;
    private String header;
    private String pattern;
    private double confidence;
    private Integer versionGroup;

    public FingerprintSource getSource() { return source; }
    public void setSource(FingerprintSource source) { this.source = source; }
    public String getHeader() { return header; }
    public void setHeader(String header) { this.header = header; }
    public String getPattern() { return pattern; }
    public void setPattern(String pattern) { this.pattern = pattern; }
    public double getConfidence() { return confidence; }
    public void setConfidence(double confidence) { this.confidence = confidence; }
    public Integer getVersionGroup() { return versionGroup; }
    public void setVersionGroup(Integer versionGroup) { this.versionGroup = versionGroup; }
}
