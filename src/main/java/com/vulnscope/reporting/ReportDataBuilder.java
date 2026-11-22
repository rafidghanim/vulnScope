package com.vulnscope.reporting;

import com.vulnscope.model.Finding;
import com.vulnscope.model.ModuleExecutionOutcome;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.ScanResult;
import com.vulnscope.model.Severity;
import com.vulnscope.model.Vulnerability;
import com.vulnscope.util.TimeUtil;
import java.time.LocalDateTime;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/** Builds a {@link ReportData} snapshot strictly from persisted {@link ScanResult} data. */
public class ReportDataBuilder {
    private static final String SCANNER_VERSION = "VulnScope 1.0";

    public ReportData build(ScanResult result) {
        if (result == null) throw new IllegalArgumentException("ScanResult must not be null.");
        String reportId = safe(result.getId(), "unknown");
        String targetUrl = result.getTarget() != null && result.getTarget().getUrl() != null
                ? result.getTarget().getUrl() : "Unspecified";
        String scanEnd = TimeUtil.format(result.getTimestamp());
        String scanStart = result.getTimestamp() != null && result.getScanDurationMillis() > 0
                ? TimeUtil.format(result.getTimestamp().minusNanos(result.getScanDurationMillis() * 1_000_000L))
                : scanEnd;
        String generatedAt = TimeUtil.format(LocalDateTime.now());
        String status = result.getStatus() != null ? result.getStatus().toString() : "UNKNOWN";
        String duration = TimeUtil.duration(result.getScanDurationMillis());

        ScanPolicy policy = result.getPolicy();
        String policySummary = policy == null
                ? "Default safe policy"
                : String.format("Max %d pages, depth %d, max %d requests, %d ms delay, same-origin: %s, subdomains: %s",
                        policy.getMaxPages(), policy.getMaxDepth(), policy.getMaxRequests(),
                        policy.getRequestDelayMillis(), policy.isSameOriginOnly() ? "Yes" : "No",
                        policy.isAllowSubdomains() ? "Yes" : "No");
        String inScope = result.getOrigin() != null ? result.getOrigin().toString() : targetUrl;
        String outOfScope = policy != null && policy.isSameOriginOnly()
                ? "Third-party origins" + (policy.isAllowSubdomains() ? "" : " and unconfigured subdomains") + "; authenticated/state-changing actions"
                : "Authenticated and state-changing actions";

        List<Finding> findings = result.getFindings() == null ? List.of() : result.getFindings();
        List<Vulnerability> legacy = result.getVulnerabilities() == null ? List.of() : result.getVulnerabilities();

        Map<Severity, Integer> counts = new EnumMap<>(Severity.class);
        for (Severity s : Severity.values()) counts.put(s, 0);
        if (!findings.isEmpty()) {
            for (Finding f : findings) {
                Severity s = f.getSeverity() == null ? Severity.INFO : f.getSeverity();
                counts.merge(s, 1, Integer::sum);
            }
        } else {
            for (Vulnerability v : legacy) {
                Severity s = v.getSeverity() == null ? Severity.INFO : v.getSeverity();
                counts.merge(s, 1, Integer::sum);
            }
        }

        int critical = counts.get(Severity.CRITICAL);
        int high = counts.get(Severity.HIGH);
        int medium = counts.get(Severity.MEDIUM);
        int low = counts.get(Severity.LOW);
        int info = counts.get(Severity.INFO);
        int total = critical + high + medium + low + info;

        int endpointCount = result.getEndpoints().size();
        int techCount = result.getTechnologies().size();
        int moduleCount = result.getModuleResults().size();
        int failedModules = (int) result.getModuleResults().stream()
                .filter(m -> m.getOutcome() == ModuleExecutionOutcome.FAILED).count();

        String executiveSummary = total == 0
                ? "Automated passive and safe-active checks completed against `" + targetUrl + "` with no matching findings recorded."
                : String.format("Automated assessment of `%s` recorded **%d** observation(s) across **%d** discovered endpoint(s) and **%d** identified technology component(s): %d Critical, %d High, %d Medium, %d Low, and %d Informational.",
                        targetUrl, total, endpointCount, techCount, critical, high, medium, low, info);

        String conclusion = total == 0
                ? "No potential weaknesses were flagged by the active dataset and modules during this assessment. Manual security testing is still recommended for authenticated or business-logic workflows."
                : "Prioritize manual validation of Critical and High observations first, apply defense-in-depth hardening where applicable, and re-run the assessment after remediation.";

        return new ReportData(
                reportId, targetUrl, scanEnd, generatedAt, status, scanStart, scanEnd, duration,
                policySummary, SCANNER_VERSION, inScope, outOfScope,
                critical, high, medium, low, info, total,
                endpointCount, techCount, result.getRequestCount(), moduleCount, failedModules,
                executiveSummary, conclusion,
                result.getTechnologies(), findings, legacy,
                result.getEndpoints(), result.getSecretCandidates(), result.getModuleResults(),
                result.getAuthSummary()
        );
    }

    private static String safe(String value, String fallback) {
        return value == null || value.isBlank() ? fallback : value;
    }
}
