package com.vulnscope.reporting;

import com.vulnscope.model.AuthSummary;
import com.vulnscope.model.Endpoint;
import com.vulnscope.model.Finding;
import com.vulnscope.model.ModuleExecutionRecord;
import com.vulnscope.model.SecretCandidate;
import com.vulnscope.model.Technology;
import com.vulnscope.model.Vulnerability;
import java.util.List;

/** Normalized, non-fabricated report data model derived from a single {@code ScanResult}. */
public record ReportData(
        String reportId,
        String targetUrl,
        String assessmentDate,
        String generatedAt,
        String assessmentStatus,
        String scanStart,
        String scanEnd,
        String scanDuration,
        String scanPolicy,
        String scannerVersion,
        String inScopeAssets,
        String outOfScopeAssets,
        int criticalCount,
        int highCount,
        int mediumCount,
        int lowCount,
        int infoCount,
        int totalFindings,
        int endpointCount,
        int technologyCount,
        int requestCount,
        int moduleCount,
        int failedModuleCount,
        String executiveSummary,
        String assessmentConclusion,
        List<Technology> technologies,
        List<Finding> findings,
        List<Vulnerability> legacyVulnerabilities,
        List<Endpoint> endpoints,
        List<SecretCandidate> secretCandidates,
        List<ModuleExecutionRecord> moduleResults,
        AuthSummary authSummary
) { }
