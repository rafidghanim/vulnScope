package com.vulnscope.verification;

import com.vulnscope.model.Evidence;
import com.vulnscope.model.Finding;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.VerificationStatus;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Coordinates safe active verification of candidate findings without altering severity or manual review status.
 */
public class VerificationEngine {
    private static final Logger LOGGER = Logger.getLogger(VerificationEngine.class.getName());
    private final List<VulnerabilityVerifier> verifiers;

    public VerificationEngine(List<VulnerabilityVerifier> verifiers) {
        this.verifiers = verifiers == null ? List.of() : List.copyOf(verifiers);
    }

    /** Verifies supported findings in-place while respecting budget, cancellation, and failure isolation. */
    public void verify(List<Finding> findings, ScanContext context, BooleanSupplier cancelled) {
        if (findings == null || findings.isEmpty() || context == null) return;
        if (!context.getVerificationConfig().isActiveVerificationEnabled()) return;
        if ("true".equals(context.getMetadata().get("offlineDemo"))) return;

        BooleanSupplier cancelCheck = cancelled == null ? () -> false : cancelled;
        List<Finding> prioritized = new ArrayList<>(findings);
        prioritized.sort(java.util.Comparator
                .comparingInt((Finding f) -> severityRank(f.getSeverity()))
                .thenComparingDouble(Finding::getConfidence)
                .reversed());
        int skippedForBudget = 0;

        for (Finding finding : prioritized) {
            if (cancelCheck.getAsBoolean() || Thread.currentThread().isInterrupted()) {
                throw new CancellationException("The scan was cancelled.");
            }
            if (finding.getVerificationStatus() == null) {
                finding.setVerificationStatus(VerificationStatus.DETECTED);
            }
            if (finding.getVerificationStatus() == VerificationStatus.VERIFIED) {
                continue;
            }
            if (!context.hasRemainingRequestBudget()) {
                if (hasSupportingVerifier(finding, context)) {
                    skippedForBudget++;
                    if (finding.getVerificationNotes() == null || finding.getVerificationNotes().isBlank()) {
                        finding.setVerificationNotes("Verification skipped: request budget exhausted.");
                    }
                }
                continue;
            }

            for (VulnerabilityVerifier verifier : verifiers) {
                if (!verifier.supports(finding, context)) continue;
                try {
                    VerificationResult result = verifier.verify(finding, context);
                    if (result != null) applyResult(finding, result);
                } catch (CancellationException ex) {
                    throw ex;
                } catch (RuntimeException ex) {
                    if (cancelCheck.getAsBoolean() || Thread.currentThread().isInterrupted()) {
                        throw new CancellationException("The scan was cancelled.");
                    }
                    LOGGER.log(Level.WARNING, "Verifier failed safely (" + verifier.getName() + "): " + ex.getMessage(), ex);
                    if (finding.getVerificationStatus() != VerificationStatus.VERIFIED) {
                        finding.setVerificationStatus(VerificationStatus.POTENTIAL);
                        finding.setVerificationNotes("Verification failed safely: " + ex.getMessage());
                    }
                }
                break;
            }
        }
        if (skippedForBudget > 0) {
            LOGGER.warning("Verification budget exhausted: skipped " + skippedForBudget + " candidate finding(s).");
        }
    }

    private boolean hasSupportingVerifier(Finding finding, ScanContext context) {
        for (VulnerabilityVerifier verifier : verifiers) {
            if (verifier.supports(finding, context)) return true;
        }
        return false;
    }

    private static int severityRank(com.vulnscope.model.Severity severity) {
        if (severity == null) return 0;
        return switch (severity) {
            case INFO -> 0;
            case LOW -> 1;
            case MEDIUM -> 2;
            case HIGH -> 3;
            case CRITICAL -> 4;
        };
    }

    private void applyResult(Finding finding, VerificationResult result) {
        if (finding.getVerificationStatus() == VerificationStatus.VERIFIED) {
            return;
        }
        boolean alreadyHasStrongerUnencoded = finding.getTitle() != null
                && (finding.getTitle().contains("Unencoded") || finding.getTitle().contains("Potential Reflected XSS"))
                && result.updatedTitle() != null && result.updatedTitle().contains("Encoded");
        if (alreadyHasStrongerUnencoded) {
            return;
        }
        if (result.status() != null) {
            finding.setVerificationStatus(result.status());
        }
        if (result.summary() != null && !result.summary().isBlank()) {
            finding.setVerificationNotes(result.summary());
        }
        if (result.updatedTitle() != null && !result.updatedTitle().isBlank()) {
            finding.setTitle(result.updatedTitle());
            if ("Reflected Input in HTML Context (Encoded)".equals(result.updatedTitle())
                    || "Reflected Input Detected".equals(result.updatedTitle())) {
                finding.setCwe(List.of());
            }
        }
        if (result.reflectionContext() != null && !result.reflectionContext().isBlank()) {
            finding.setReflectionContext(result.reflectionContext());
        }
        if (result.encodingAnalysis() != null && !result.encodingAnalysis().isBlank()) {
            finding.setEncodingAnalysis(result.encodingAnalysis());
        }
        if (result.browserValidationStatus() != null && !result.browserValidationStatus().isBlank()) {
            finding.setBrowserValidationStatus(result.browserValidationStatus());
        }
        if (result.suggestedConfidence() != null && result.status() != VerificationStatus.NOT_REPRODUCIBLE) {
            finding.setConfidence(Math.max(finding.getConfidence(), result.suggestedConfidence()));
        } else if (result.status() == VerificationStatus.NOT_REPRODUCIBLE && result.suggestedConfidence() != null) {
            finding.setConfidence(Math.min(finding.getConfidence(), result.suggestedConfidence()));
        }
        if (!result.evidence().isEmpty()) {
            List<Evidence> merged = new ArrayList<>(finding.getEvidence());
            for (Evidence item : result.evidence()) {
                boolean dup = merged.stream().anyMatch(e -> safe(e.getType()).equals(safe(item.getType()))
                        && safe(e.getSource()).equals(safe(item.getSource()))
                        && safe(e.getValue()).equals(safe(item.getValue())));
                if (!dup) merged.add(item);
            }
            finding.setEvidence(merged);
        }
    }

    private String safe(Object o) { return o == null ? "" : o.toString(); }
}
