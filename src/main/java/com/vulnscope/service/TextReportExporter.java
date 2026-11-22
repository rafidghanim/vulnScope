package com.vulnscope.service;

import com.vulnscope.model.ScanResult;
import com.vulnscope.model.Technology;
import com.vulnscope.model.Vulnerability;
import com.vulnscope.model.Finding;
import com.vulnscope.model.Endpoint;
import com.vulnscope.model.SecretCandidate;
import com.vulnscope.util.OriginUtil;
import com.vulnscope.util.TimeUtil;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/** Renders a human-readable assessment report, including only masked secret observations. */
public class TextReportExporter implements Exportable {
    @Override
    public void export(ScanResult result, Path output) throws IOException {
        StringBuilder report = new StringBuilder("VulnScope Security Assessment Report\n")
                .append("=====================================\n\n")
                .append("Target: ").append(result.getTarget().getUrl()).append('\n')
                .append("Scan Date: ").append(TimeUtil.format(result.getTimestamp())).append('\n')
                .append("HTTP Status: ").append(result.getHttpStatus()).append('\n')
                .append("Duration: ").append(TimeUtil.duration(result.getScanDurationMillis())).append('\n')
                .append("Requests: ").append(result.getRequestCount()).append("\nPages crawled: ").append(result.getPagesCrawled()).append("\n\n");
        var auth = result.getAuthSummary();
        report.append("Authentication Summary:\n");
        if (auth == null) {
            report.append("Method: NONE\nState: NOT_CONFIGURED (Anonymous-only assessment)\nMFA Detected: No\n\n");
        } else {
            report.append("Method: ").append(auth.getMethod())
                    .append("\nState: ").append(auth.getFinalState())
                    .append("\nMFA Detected: ").append(auth.isMfaDetected() ? "Yes" : "No")
                    .append(auth.getMfaReason() != null && !auth.getMfaReason().isBlank() ? " (" + auth.getMfaReason() + ")" : "")
                    .append("\nSession Expiration Events: ").append(auth.getSessionExpirationEvents())
                    .append("\nAnonymous Routes: ").append(auth.getAnonymousRouteCount())
                    .append("\nAuthenticated Routes: ").append(auth.getAuthenticatedRouteCount())
                    .append(" (AUTHENTICATED_ONLY: ").append(auth.getAuthenticatedOnlyRouteCount()).append(')')
                    .append("\nAnonymous Findings: ").append(auth.getAnonymousFindingCount())
                    .append("\nAuthenticated Findings: ").append(auth.getAuthenticatedFindingCount())
                    .append("\nPhase Requests (Anon / Auth / Auth-Scan / Verify): ")
                    .append(auth.getAnonymousRequestsUsed()).append(" / ")
                    .append(auth.getAuthRequestsUsed()).append(" / ")
                    .append(auth.getAuthenticatedScanRequestsUsed()).append(" / ")
                    .append(auth.getVerificationRequestsUsed()).append('\n');
            if (auth.getDiscoveredLoginUrl() != null && !auth.getDiscoveredLoginUrl().isBlank()) {
                report.append("Discovered Login URL: ").append(auth.getDiscoveredLoginUrl()).append('\n');
            }
            if (auth.isAutoRegistrationAttempted()) {
                report.append("Auto-Registration: ").append(auth.isAutoRegistrationSucceeded() ? "Succeeded" : "Failed / Stopped");
                if (auth.getRegisteredUsername() != null && !auth.getRegisteredUsername().isBlank()) {
                    report.append(" (Account: ").append(auth.getRegisteredUsername()).append(')');
                }
                if (auth.getRegistrationUrl() != null && !auth.getRegistrationUrl().isBlank()) {
                    report.append(" at ").append(auth.getRegistrationUrl());
                }
                report.append('\n');
                if (auth.getRegistrationDetail() != null && !auth.getRegistrationDetail().isBlank()) {
                    report.append("Registration Detail: ").append(auth.getRegistrationDetail()).append('\n');
                }
            }
            if (auth.getInterventionReason() != null && !auth.getInterventionReason().isBlank()) {
                report.append("Intervention Required: ").append(auth.getInterventionReason()).append('\n');
            }
            if (!auth.getUntestedRoutes().isEmpty()) {
                report.append("Untested Routes:\n");
                for (String route : auth.getUntestedRoutes()) {
                    report.append("  - ").append(route).append('\n');
                }
            }
            report.append('\n');
        }
        report.append("Detected Technologies:\n");
        if (result.getTechnologies().isEmpty()) report.append("- None detected\n");
        for (Technology technology : result.getTechnologies()) {
            report.append("- ").append(technology.getName()).append(' ')
                    .append(technology.getVersion() == null ? "(version unknown)" : technology.getVersion())
                    .append(" — confidence ").append(String.format("%.0f%%", technology.getConfidence())).append('\n');
        }
        if (result.getTlsMetadata() != null) {
            var tls = result.getTlsMetadata();
            report.append("\nTLS Metadata:\nProtocol: ").append(tls.getProtocol())
                    .append("\nCertificate subject: ").append(tls.getCertificateSubject())
                    .append("\nIssuer: ").append(tls.getIssuer())
                    .append("\nValid from: ").append(tls.getValidFrom())
                    .append("\nValid until: ").append(tls.getValidUntil())
                    .append("\nDays remaining: ").append(tls.getDaysRemaining())
                    .append("\nHostname match: ").append(tls.isHostnameMatch()).append('\n');
        }
        report.append("\nDiscovered Endpoints:\n");
        if (result.getEndpoints().isEmpty()) report.append("- None recorded\n");
        for (Endpoint endpoint : result.getEndpoints()) report.append("- ").append(endpoint.getMethod()).append(' ').append(endpoint.getUri())
                .append(" — ").append(endpoint.getStatusCode() == 0 ? "not requested" : endpoint.getStatusCode()).append('\n');
        report.append("\nSensitive Data Exposure Recon:\n");
        if (result.getSecretCandidates().isEmpty()) report.append("- No potential secret exposures found.\n");
        for (SecretCandidate candidate : result.getSecretCandidates()) {
            report.append("\nPotential Secret Exposure — ").append(candidate.getPatternName()).append('\n')
                    .append("Site: ").append(candidate.getOrigin()).append('\n')
                    .append("Location: ").append(OriginUtil.normalizedPath(candidate.getSourceUrl())).append(':').append(candidate.getLineNumber()).append('\n')
                    .append("Identifier: ").append(candidate.getIdentifier()).append('\n')
                    .append("Value: ").append(candidate.getMaskedValue()).append('\n')
                    .append("Pattern: ").append(candidate.getPatternId()).append('\n')
                    .append("Confidence: ").append(String.format("%.0f%%", candidate.getConfidence())).append('\n')
                    .append("Recommendation: Remove credentials from client-accessible resources, rotate potentially exposed credentials, and use server-side secret management.\n");
        }
        report.append("\nPotential Findings:\n");
        if (result.getFindings().isEmpty() && result.getVulnerabilities().isEmpty()) report.append("- No local definitions matched.\n");
        for (Finding finding : result.getFindings()) {
            report.append("\n").append(finding.getDefinitionId()).append(" — ").append(finding.getTitle()).append('\n')
                    .append("Status: ").append(finding.getStatus()).append(" (potential finding)\n")
                    .append("Endpoint: ").append(finding.getEndpoint()).append('\n')
                    .append("Severity: ").append(finding.getSeverity()).append("\nCVSS: ").append(finding.getCvss()).append('\n')
                    .append("Confidence: ").append(String.format("%.0f%%", finding.getConfidence())).append('\n')
                    .append("Description: ").append(finding.getDescription()).append('\n')
                    .append("Evidence:\n");
            finding.getEvidence().forEach(evidence -> report.append("  - ").append(evidence.getType()).append(": ").append(evidence.getValue())
                    .append(" — ").append(evidence.getExplanation()).append('\n'));
            report.append("Recommendation: ").append(finding.getRecommendation()).append('\n');
            if (!finding.getReferences().isEmpty()) report.append("References: ").append(String.join(", ", finding.getReferences())).append('\n');
        }
        // Older history entries remain exportable after the model evolution.
        for (Vulnerability vulnerability : result.getVulnerabilities()) {
            report.append("\n").append(vulnerability.getCveId()).append(" — Potential CVE Match\n")
                    .append("Product: ").append(vulnerability.getProduct()).append(' ').append(vulnerability.getDetectedVersion()).append('\n')
                    .append("Affected versions: ").append(vulnerability.getAffectedVersion()).append('\n')
                    .append("Severity: ").append(vulnerability.getSeverity()).append('\n')
                    .append("CVSS: ").append(vulnerability.getCvssScore()).append('\n')
                    .append("Description: ").append(vulnerability.getDescription()).append('\n')
                    .append("Recommendation: ").append(vulnerability.getRecommendation()).append('\n')
                    .append("Reference: ").append(vulnerability.getReferenceUrl()).append('\n');
        }
        report.append("\nDisclaimer:\nPotential vulnerability matches require manual verification. ")
                .append("Technology and version fingerprints do not prove exploitability.\n");
        Files.writeString(output, report.toString(), StandardCharsets.UTF_8);
    }
}
