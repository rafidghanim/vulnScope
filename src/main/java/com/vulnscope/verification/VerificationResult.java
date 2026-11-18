package com.vulnscope.verification;

import com.vulnscope.model.Evidence;
import com.vulnscope.model.VerificationStatus;
import java.util.List;

/** Immutable outcome produced by a {@link VulnerabilityVerifier}. */
public record VerificationResult(
        VerificationStatus status,
        Double suggestedConfidence,
        List<Evidence> evidence,
        String summary,
        String updatedTitle,
        String reflectionContext,
        String encodingAnalysis,
        String browserValidationStatus) {

    public VerificationResult {
        evidence = evidence == null ? List.of() : List.copyOf(evidence);
    }

    public static VerificationResult of(VerificationStatus status, double confidence, List<Evidence> evidence, String summary) {
        return new VerificationResult(status, confidence, evidence, summary, null, null, null, null);
    }

    public static VerificationResult detailed(VerificationStatus status, double confidence, List<Evidence> evidence,
                                              String summary, String updatedTitle, String reflectionContext,
                                              String encodingAnalysis, String browserValidationStatus) {
        return new VerificationResult(status, confidence, evidence, summary, updatedTitle,
                reflectionContext, encodingAnalysis, browserValidationStatus);
    }

    public static VerificationResult inconclusive(String summary) {
        return new VerificationResult(VerificationStatus.POTENTIAL, null, List.of(), summary, null, null, null, null);
    }
}
