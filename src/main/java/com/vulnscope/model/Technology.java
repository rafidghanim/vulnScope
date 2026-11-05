package com.vulnscope.model;

import java.util.ArrayList;
import java.util.List;

/**
 * A scan-owned technology observation with optional observable version and supporting evidence.
 * Independent observations are merged by name and receive a bounded confidence bonus.
 */
public class Technology {
    private String name;
    private String version;
    private TechnologyType type;
    private double confidence;
    private List<String> evidence = new ArrayList<>();

    public Technology() { }

    public Technology(String name, String version, TechnologyType type, double confidence, String evidence) {
        this.name = name;
        this.version = version;
        this.type = type;
        this.confidence = confidence;
        if (evidence != null && !evidence.isBlank()) this.evidence.add(evidence);
    }

    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getVersion() { return version; }
    public void setVersion(String version) { this.version = version; }
    public TechnologyType getType() { return type; }
    public void setType(TechnologyType type) { this.type = type; }
    public double getConfidence() { return confidence; }
    public void setConfidence(double confidence) { this.confidence = Math.min(100.0, Math.max(0.0, confidence)); }
    public List<String> getEvidence() { return evidence; }
    public void setEvidence(List<String> evidence) { this.evidence = evidence == null ? new ArrayList<>() : new ArrayList<>(evidence); }

    public void merge(Technology other) {
        if ((version == null || version.isBlank()) && other.version != null && !other.version.isBlank()) version = other.version;
        boolean independentEvidence = other.evidence.stream().anyMatch(item -> !evidence.contains(item));
        confidence = Math.min(100.0, Math.max(confidence, other.confidence) + (independentEvidence ? 5.0 : 0.0));
        for (String item : other.evidence) if (!evidence.contains(item)) evidence.add(item);
    }
}
