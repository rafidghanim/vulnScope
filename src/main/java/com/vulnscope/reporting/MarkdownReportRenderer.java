package com.vulnscope.reporting;

import com.vulnscope.model.Endpoint;
import com.vulnscope.model.Evidence;
import com.vulnscope.model.Finding;
import com.vulnscope.model.FindingStatus;
import com.vulnscope.model.ModuleExecutionRecord;
import com.vulnscope.model.SecretCandidate;
import com.vulnscope.model.Technology;
import com.vulnscope.model.Vulnerability;
import com.vulnscope.model.VulnerabilityCategory;
import com.vulnscope.repository.CweMappingRepository;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Renders a {@link ReportData} instance into Markdown using bundled templates. */
public class MarkdownReportRenderer {
    private static final String REPORT_TEMPLATE = "/report/templates/report-template.md";
    private static final String FINDING_TEMPLATE = "/report/templates/finding-template.md";
    private final CweMappingRepository cweRepository;

    public MarkdownReportRenderer() {
        this(new CweMappingRepository());
    }

    public MarkdownReportRenderer(CweMappingRepository cweRepository) {
        this.cweRepository = cweRepository;
    }

    public String render(ReportData data) throws IOException {
        return render(data, false);
    }

    public String render(ReportData data, boolean keepTocMarker) throws IOException {
        String template = loadResource(REPORT_TEMPLATE);
        String findingTemplate = loadResource(FINDING_TEMPLATE);

        Map<String, String> values = new LinkedHashMap<>();
        values.put("report_id", data.reportId());
        values.put("target_url", data.targetUrl());
        values.put("assessment_date", data.assessmentDate());
        values.put("generated_at", data.generatedAt());
        values.put("assessment_status", data.assessmentStatus());
        values.put("critical_count", String.valueOf(data.criticalCount()));
        values.put("high_count", String.valueOf(data.highCount()));
        values.put("medium_count", String.valueOf(data.mediumCount()));
        values.put("low_count", String.valueOf(data.lowCount()));
        values.put("info_count", String.valueOf(data.infoCount()));
        values.put("total_findings", String.valueOf(data.totalFindings()));
        values.put("executive_summary", data.executiveSummary());
        values.put("endpoint_count", String.valueOf(data.endpointCount()));
        values.put("technology_count", String.valueOf(data.technologyCount()));
        values.put("scan_start", data.scanStart());
        values.put("scan_end", data.scanEnd());
        values.put("scan_duration", data.scanDuration());
        values.put("scan_policy", data.scanPolicy());
        values.put("scanner_version", data.scannerVersion());
        values.put("in_scope_assets", data.inScopeAssets());
        values.put("out_of_scope_assets", data.outOfScopeAssets());
        values.put("authentication_summary", renderAuthenticationSummary(data));
        values.put("technology_table", renderTechnologyTable(data.technologies()));
        values.put("severity_distribution", renderSeverityDistribution(data));
        values.put("findings_summary_table", renderFindingsSummaryRows(data));
        values.put("findings_by_category", renderFindingsByCategory(data));
        values.put("findings_details", renderFindingsDetails(data, findingTemplate));
        values.put("remediation_summary", renderRemediationSummary(data));
        values.put("endpoint_inventory", renderEndpointInventory(data.endpoints()));
        values.put("request_count", String.valueOf(data.requestCount()));
        values.put("module_count", String.valueOf(data.moduleCount()));
        values.put("failed_module_count", String.valueOf(data.failedModuleCount()));
        values.put("technical_evidence", renderTechnicalAppendix(data));
        values.put("assessment_conclusion", data.assessmentConclusion());

        String output = template;
        for (Map.Entry<String, String> entry : values.entrySet()) {
            output = output.replace("{{" + entry.getKey() + "}}", entry.getValue());
        }
        if (!keepTocMarker) {
            output = output.replace("{{table_of_contents}}", buildMarkdownToc(output));
        }
        return output;
    }

    private String buildMarkdownToc(String markdown) {
        StringBuilder sb = new StringBuilder("**Table of Contents**\n\n");
        for (String line : markdown.split("\\R")) {
            if (line.startsWith("# ")) {
                String title = line.substring(2).trim();
                sb.append("- [").append(title).append("](#").append(slug(title)).append(")\n");
            } else if (line.startsWith("## ")) {
                String title = line.substring(3).trim();
                sb.append("  - [").append(title).append("](#").append(slug(title)).append(")\n");
            } else if (line.startsWith("### ")) {
                String title = line.substring(4).trim();
                sb.append("    - [").append(title).append("](#").append(slug(title)).append(")\n");
            }
        }
        return sb.toString().trim();
    }

    private static String slug(String title) {
        return title.toLowerCase(java.util.Locale.ROOT)
                .replaceAll("[^a-z0-9\\s-]", "")
                .trim()
                .replaceAll("\\s+", "-");
    }

    private String renderAuthenticationSummary(ReportData data) {
        var auth = data.authSummary();
        if (auth == null) {
            long anonEndpoints = data.endpoints().stream()
                    .filter(e -> e.getAccessContext() == com.vulnscope.model.AccessContext.GUEST).count();
            return """
                    | Authentication Property | Value |
                    |---|---|
                    | Method | NONE |
                    | Final State | NOT_CONFIGURED (Anonymous-only assessment) |
                    | MFA Detected | No |
                    | Anonymous Endpoints | %d |
                    | Authenticated Endpoints | 0 |
                    | Anonymous Findings | %d |
                    | Authenticated Findings | 0 |""".formatted(anonEndpoints, data.totalFindings());
        }
        String mfaText = auth.isMfaDetected()
                ? "Yes" + (auth.getMfaReason() == null || auth.getMfaReason().isBlank() ? "" : " — " + cell(auth.getMfaReason()))
                : "No";
        StringBuilder sb = new StringBuilder("""
                | Authentication Property | Value |
                |---|---|
                | Method | %s |
                | Final State | %s |
                | MFA Detected | %s |
                | Session Expiration Events | %d |
                | Anonymous Routes | %d |
                | Authenticated Routes (AUTHENTICATED_ONLY) | %d (%d) |
                | Anonymous Findings | %d |
                | Authenticated Findings | %d |
                | Requests (Anon / Auth / Auth-Scan / Verify) | %d / %d / %d / %d |"""
                .formatted(
                        auth.getMethod(),
                        auth.getFinalState(),
                        mfaText,
                        auth.getSessionExpirationEvents(),
                        auth.getAnonymousRouteCount(),
                        auth.getAuthenticatedRouteCount(),
                        auth.getAuthenticatedOnlyRouteCount(),
                        auth.getAnonymousFindingCount(),
                        auth.getAuthenticatedFindingCount(),
                        auth.getAnonymousRequestsUsed(),
                        auth.getAuthRequestsUsed(),
                        auth.getAuthenticatedScanRequestsUsed(),
                        auth.getVerificationRequestsUsed()));
        if (auth.getDiscoveredLoginUrl() != null && !auth.getDiscoveredLoginUrl().isBlank()) {
            sb.append("\n| Discovered Login URL | `").append(inlineCode(auth.getDiscoveredLoginUrl())).append("` |");
        }
        if (auth.isAutoRegistrationAttempted()) {
            sb.append("\n| Auto-Registration | ").append(auth.isAutoRegistrationSucceeded() ? "Succeeded" : "Failed / Stopped");
            if (auth.getRegisteredUsername() != null && !auth.getRegisteredUsername().isBlank()) {
                sb.append(" (Account: `").append(inlineCode(auth.getRegisteredUsername())).append("`)");
            }
            if (auth.getRegistrationUrl() != null && !auth.getRegistrationUrl().isBlank()) {
                sb.append(" at `").append(inlineCode(auth.getRegistrationUrl())).append("`");
            }
            sb.append(" |");
            if (auth.getRegistrationDetail() != null && !auth.getRegistrationDetail().isBlank()) {
                sb.append("\n| Registration Detail | ").append(cell(auth.getRegistrationDetail())).append(" |");
            }
        }
        if (auth.getInterventionReason() != null && !auth.getInterventionReason().isBlank()) {
            sb.append("\n| Intervention Required | ").append(cell(auth.getInterventionReason())).append(" |");
        }
        if (!auth.getUntestedRoutes().isEmpty()) {
            sb.append("\n\n**Untested Routes (Budget / Session Limitations):**\n");
            for (String route : auth.getUntestedRoutes()) {
                sb.append("- `").append(inlineCode(route)).append("`\n");
            }
        }
        return sb.toString().trim();
    }

    private String renderTechnologyTable(List<Technology> technologies) {
        if (technologies.isEmpty()) return "*No technologies were identified during this assessment.*";
        StringBuilder sb = new StringBuilder("| Technology | Version | Type | Confidence | Detection Source |\n|---|---|---|---:|---|\n");
        for (Technology tech : technologies) {
            String version = tech.getVersion() == null || tech.getVersion().isBlank() ? "Unknown" : tech.getVersion();
            String type = tech.getType() == null ? "Other" : tech.getType().toString();
            String source = tech.getEvidence().isEmpty() ? "Passive signature" : String.join("; ", tech.getEvidence());
            sb.append("| ").append(cell(tech.getName()))
                    .append(" | ").append(cell(version))
                    .append(" | ").append(cell(type))
                    .append(" | ").append(String.format("%.0f%%", tech.getConfidence()))
                    .append(" | ").append(cell(source)).append(" |\n");
        }
        return sb.toString().trim();
    }

    private String renderSeverityDistribution(ReportData data) {
        if (data.totalFindings() == 0) return "*No findings recorded.*";
        return String.format("- **Critical:** %d (%.1f%%)\n- **High:** %d (%.1f%%)\n- **Medium:** %d (%.1f%%)\n- **Low:** %d (%.1f%%)\n- **Informational:** %d (%.1f%%)",
                data.criticalCount(), pct(data.criticalCount(), data.totalFindings()),
                data.highCount(), pct(data.highCount(), data.totalFindings()),
                data.mediumCount(), pct(data.mediumCount(), data.totalFindings()),
                data.lowCount(), pct(data.lowCount(), data.totalFindings()),
                data.infoCount(), pct(data.infoCount(), data.totalFindings()));
    }

    private String renderFindingsSummaryRows(ReportData data) {
        if (data.findings().isEmpty() && data.legacyVulnerabilities().isEmpty()) {
            return "| — | No findings recorded | — | — | — |";
        }
        StringBuilder sb = new StringBuilder();
        for (Finding f : data.findings()) {
            sb.append("| ").append(cell(orDash(f.getDefinitionId())))
                    .append(" | ").append(cell(orDash(f.getTitle())))
                    .append(" | ").append(cell(String.valueOf(f.getSeverity())))
                    .append(" | ").append(String.format("%.0f%% (%s)", f.getConfidence(), f.getConfidenceLabel()))
                    .append(" | `").append(cell(orDash(f.getEndpoint()))).append("` |\n");
        }
        for (Vulnerability v : data.legacyVulnerabilities()) {
            sb.append("| ").append(cell(orDash(v.getCveId())))
                    .append(" | ").append(cell("Potential CVE Match: " + orDash(v.getProduct())))
                    .append(" | ").append(cell(String.valueOf(v.getSeverity())))
                    .append(" | — | — |\n");
        }
        return sb.toString().trim();
    }

    private String renderFindingsByCategory(ReportData data) {
        if (data.findings().isEmpty()) return "*No categorized findings recorded.*";
        Map<VulnerabilityCategory, Integer> byCat = new LinkedHashMap<>();
        for (Finding f : data.findings()) {
            VulnerabilityCategory cat = f.getCategory() == null ? VulnerabilityCategory.SECURITY_MISCONFIGURATION : f.getCategory();
            byCat.merge(cat, 1, Integer::sum);
        }
        StringBuilder sb = new StringBuilder();
        byCat.forEach((cat, count) -> sb.append("- **").append(cat).append(":** ").append(count).append('\n'));
        return sb.toString().trim();
    }

    private String renderFindingsDetails(ReportData data, String findingTemplate) {
        if (data.findings().isEmpty() && data.legacyVulnerabilities().isEmpty()) {
            return "*No detailed findings were recorded for this assessment.*";
        }
        StringBuilder sb = new StringBuilder();
        int idx = 1;
        for (Finding f : data.findings()) {
            String statusText = switch (f.getStatus() == null ? FindingStatus.POTENTIAL : f.getStatus()) {
                case MANUALLY_CONFIRMED -> "MANUALLY_CONFIRMED";
                case LIKELY -> "LIKELY (Requires manual verification)";
                case INFORMATIONAL -> "INFORMATIONAL";
                case FALSE_POSITIVE -> "FALSE_POSITIVE";
                case POTENTIAL -> "POTENTIAL (Requires manual verification)";
            };
            String cwe = cweRepository.resolveDisplayCwe(f.getDefinitionId());
            String param = f.getParameter() == null || f.getParameter().isBlank() ? "N/A" : "`" + f.getParameter() + "`";

            StringBuilder ev = new StringBuilder();
            if (f.getEvidence().isEmpty()) {
                ev.append("- No additional evidence recorded.\n");
            } else {
                for (Evidence e : f.getEvidence()) {
                    ev.append("- **").append(e.getType()).append("** (").append(orDash(e.getSource())).append("): `")
                            .append(inlineCode(orDash(e.getValue()))).append("`");
                    if (e.getExplanation() != null && !e.getExplanation().isBlank()) {
                        ev.append(" — ").append(e.getExplanation());
                    }
                    ev.append('\n');
                }
            }
            String refs = f.getReferences().isEmpty() ? "" : "**References**\n\n- " + String.join("\n- ", f.getReferences()) + "\n";

            String verif = f.formatVerificationDetails();
            String description = verif.isEmpty() ? orDash(f.getDescription()) : orDash(f.getDescription()) + "\n\n" + verif.replace("\n", "\n\n");
            String block = findingTemplate
                    .replace("{{finding_index}}", String.valueOf(idx++))
                    .replace("{{finding_title}}", orDash(f.getTitle()))
                    .replace("{{finding_id}}", orDash(f.getDefinitionId()))
                    .replace("{{severity}}", String.valueOf(f.getSeverity()))
                    .replace("{{confidence}}", String.format("%.0f%% (%s)", f.getConfidence(), f.getConfidenceLabel()))
                    .replace("{{status}}", statusText)
                    .replace("{{access_context}}", String.valueOf(f.getAccessContext()))
                    .replace("{{cvss}}", String.format("%.1f", f.getCvss()))
                    .replace("{{cwe}}", cwe)
                    .replace("{{endpoint}}", orDash(f.getEndpoint()))
                    .replace("{{parameter}}", param)
                    .replace("{{description}}", description)
                    .replace("{{evidence_block}}", ev.toString().trim())
                    .replace("{{recommendation}}", orDash(f.getRecommendation()))
                    .replace("{{references_block}}", refs);
            sb.append(block).append('\n');
        }
        return sb.toString().trim();
    }

    private String renderRemediationSummary(ReportData data) {
        if (data.findings().isEmpty()) return "- Continue routine security monitoring and periodic re-assessments.";
        Set<String> recs = new LinkedHashSet<>();
        for (Finding f : data.findings()) {
            if (f.getRecommendation() != null && !f.getRecommendation().isBlank()) {
                recs.add("- **" + orDash(f.getTitle()) + ":** " + f.getRecommendation().trim());
            }
        }
        return recs.isEmpty() ? "- Review individual findings for remediation guidance." : String.join("\n", recs);
    }

    private String renderEndpointInventory(List<Endpoint> endpoints) {
        if (endpoints.isEmpty()) return "*No endpoints recorded.*";
        StringBuilder sb = new StringBuilder("| Method | URL / Route | Source | HTTP Status |\n|---|---|---|---:|\n");
        for (Endpoint ep : endpoints) {
            String status = ep.getStatusCode() == 0 ? "Not requested" : String.valueOf(ep.getStatusCode());
            sb.append("| ").append(cell(orDash(ep.getMethod())))
                    .append(" | `").append(cell(String.valueOf(ep.getUri()))).append("`")
                    .append(" | ").append(cell(String.valueOf(ep.getSource())))
                    .append(" | ").append(status).append(" |\n");
        }
        return sb.toString().trim();
    }

    private String renderTechnicalAppendix(ReportData data) {
        StringBuilder sb = new StringBuilder();
        if (!data.secretCandidates().isEmpty()) {
            sb.append("### Masked Secret Candidates\n\n");
            for (SecretCandidate c : data.secretCandidates()) {
                sb.append("- **").append(orDash(c.getPatternName())).append("** (`").append(orDash(c.getPatternId()))
                        .append("`) at `").append(c.getSourceUrl()).append(':').append(c.getLineNumber())
                        .append("` — Masked value: `").append(orDash(c.getMaskedValue())).append("`\n");
            }
            sb.append('\n');
        }
        if (!data.moduleResults().isEmpty()) {
            sb.append("### Scanner Module Diagnostics\n\n| Module | Outcome | Findings | Notes |\n|---|---|---:|---|\n");
            for (ModuleExecutionRecord r : data.moduleResults()) {
                sb.append("| ").append(cell(orDash(r.getModuleName())))
                        .append(" | ").append(r.getOutcome())
                        .append(" | ").append(r.getFindingCount())
                        .append(" | ").append(cell(r.getMessage() == null ? "—" : r.getMessage())).append(" |\n");
            }
        }
        return sb.isEmpty() ? "*No additional technical diagnostics recorded.*" : sb.toString().trim();
    }

    private String loadResource(String path) throws IOException {
        try (InputStream in = MarkdownReportRenderer.class.getResourceAsStream(path)) {
            if (in == null) throw new IOException("Missing report template resource: " + path);
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static double pct(int part, int total) { return total == 0 ? 0.0 : (part * 100.0) / total; }
    private static String orDash(String v) { return v == null || v.isBlank() ? "—" : v; }
    private static String cell(String v) { return v.replace("|", "\\|").replace("\r", " ").replace("\n", " "); }
    private static String inlineCode(String v) { return v.replace("`", "'").replace("\r", " ").replace("\n", " "); }
}
