package com.vulnscope.service;

import com.vulnscope.model.Evidence;
import com.vulnscope.model.Finding;
import com.vulnscope.model.Severity;
import com.vulnscope.model.VerificationStatus;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Deduplicates candidate findings, merges independent evidence, and sorts by local risk score. */
public class FindingEngine {
    /**
     * Merges by {@code definitionId + endpoint + parameter}, caps confidence, and returns highest
     * local risk first.
     */
    public List<Finding> deduplicateAndPrioritize(List<Finding> candidates) {
        Map<String, Finding> merged = new LinkedHashMap<>();
        for (Finding candidate : candidates) {
            String key = candidate.getDefinitionId() + "|" + candidate.getAccessContext() + "|"
                    + safe(candidate.getEndpoint()) + "|" + safe(candidate.getParameter());
            merged.merge(key, candidate, this::merge);
        }
        List<Finding> findings = new ArrayList<>(merged.values());
        findings.sort(Comparator.comparingDouble(this::riskScore).reversed()
                .thenComparing(Finding::getTitle, Comparator.nullsLast(String::compareToIgnoreCase)));
        return findings;
    }

    /** Returns severity weight multiplied by confidence; this is not an official CVSS score. */
    public double riskScore(Finding finding) {
        return severityWeight(finding.getSeverity()) * finding.getConfidence();
    }

    private Finding merge(Finding existing, Finding incoming) {
        List<Evidence> evidence = new ArrayList<>(existing.getEvidence());
        int previousEvidenceCount = evidence.size();
        for (Evidence item : incoming.getEvidence()) {
            boolean duplicate = evidence.stream().anyMatch(current -> safe(current.getType()).equals(safe(item.getType()))
                    && safe(current.getSource()).equals(item.getSource()) && safe(current.getValue()).equals(item.getValue()));
            if (!duplicate) evidence.add(item);
        }
        existing.setEvidence(evidence);
        double independentEvidenceBonus = evidence.size() > previousEvidenceCount ? 5 : 0;
        existing.setConfidence(Math.min(100, Math.max(existing.getConfidence(), incoming.getConfidence()) + independentEvidenceBonus));
        existing.setVerificationStatus(strongerVerification(existing.getVerificationStatus(), incoming.getVerificationStatus()));
        if (isBlank(existing.getHttpMethod()) && !isBlank(incoming.getHttpMethod())) existing.setHttpMethod(incoming.getHttpMethod());
        if (isBlank(existing.getReflectionContext()) && !isBlank(incoming.getReflectionContext())) existing.setReflectionContext(incoming.getReflectionContext());
        if (isBlank(existing.getEncodingAnalysis()) && !isBlank(incoming.getEncodingAnalysis())) existing.setEncodingAnalysis(incoming.getEncodingAnalysis());
        if (isBlank(existing.getBrowserValidationStatus()) && !isBlank(incoming.getBrowserValidationStatus())) existing.setBrowserValidationStatus(incoming.getBrowserValidationStatus());
        if (isBlank(existing.getVerificationNotes()) && !isBlank(incoming.getVerificationNotes())) existing.setVerificationNotes(incoming.getVerificationNotes());
        return existing;
    }

    private boolean isBlank(String value) { return value == null || value.isBlank(); }

    private VerificationStatus strongerVerification(VerificationStatus a, VerificationStatus b) {
        return verificationRank(b) > verificationRank(a) ? b : a;
    }

    private int verificationRank(VerificationStatus status) {
        if (status == null) return 0;
        return switch (status) {
            case NOT_REPRODUCIBLE -> 1;
            case DETECTED -> 2;
            case POTENTIAL -> 3;
            case VERIFIED -> 4;
        };
    }

    private int severityWeight(Severity severity) {
        if (severity == null) return 0;
        return switch (severity) { case INFO -> 0; case LOW -> 1; case MEDIUM -> 2; case HIGH -> 3; case CRITICAL -> 4; };
    }

    private String safe(Object value) { return value == null ? "" : value.toString(); }
}
