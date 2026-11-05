package com.vulnscope.model;

import java.util.ArrayList;
import java.util.List;

/**
 * Result returned by a vulnerability detection strategy.
 *
 * <p>A successful result carries sanitized evidence plus optional endpoint, parameter, and
 * technology context. It is not itself a persisted finding; {@code DetectionEngine} performs
 * that conversion.</p>
 */
public class DetectionResult {
    private final boolean matched;
    private final double confidence;
    private final String endpoint;
    private final String parameter;
    private final List<Evidence> evidence;
    private final String technology;

    private DetectionResult(boolean matched, double confidence, String endpoint, String parameter, List<Evidence> evidence, String technology) {
        this.matched = matched; this.confidence = confidence; this.endpoint = endpoint; this.parameter = parameter;
        this.evidence = evidence == null ? List.of() : List.copyOf(evidence); this.technology = technology;
    }
    public static DetectionResult noMatch() { return new DetectionResult(false, 0, null, null, List.of(), null); }
    public static DetectionResult match(double confidence, String endpoint, List<Evidence> evidence, String technology) {
        return new DetectionResult(true, Math.max(0, Math.min(100, confidence)), endpoint, null, evidence, technology);
    }
    public boolean isMatched() { return matched; }
    public double getConfidence() { return confidence; }
    public String getEndpoint() { return endpoint; }
    public String getParameter() { return parameter; }
    public List<Evidence> getEvidence() { return new ArrayList<>(evidence); }
    public String getTechnology() { return technology; }
}
