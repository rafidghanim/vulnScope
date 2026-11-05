package com.vulnscope.model;

/** Human-readable, sanitized explanation supporting a generated finding. */
public class Evidence {
    private EvidenceType type;
    private String source;
    private String value;
    private String explanation;

    public Evidence() { }
    public Evidence(EvidenceType type, String source, String value, String explanation) {
        this.type = type; this.source = source; this.value = value; this.explanation = explanation;
    }
    public EvidenceType getType() { return type; }
    public void setType(EvidenceType type) { this.type = type; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public String getValue() { return value; }
    public void setValue(String value) { this.value = value; }
    public String getExplanation() { return explanation; }
    public void setExplanation(String explanation) { this.explanation = explanation; }
}
