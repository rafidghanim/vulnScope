package com.vulnscope.reporting;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vulnscope.model.Endpoint;
import com.vulnscope.model.EndpointSource;
import com.vulnscope.model.Evidence;
import com.vulnscope.model.EvidenceType;
import com.vulnscope.model.Finding;
import com.vulnscope.model.FindingStatus;
import com.vulnscope.model.ModuleCategory;
import com.vulnscope.model.ModuleExecutionOutcome;
import com.vulnscope.model.ModuleExecutionRecord;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.ScanResult;
import com.vulnscope.model.ScanStatus;
import com.vulnscope.model.ScanTarget;
import com.vulnscope.model.Severity;
import com.vulnscope.model.Technology;
import com.vulnscope.model.TechnologyType;
import com.vulnscope.model.VulnerabilityCategory;
import com.vulnscope.service.ReportService;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ReportingPipelineTest {
    @TempDir Path tempDir;

    @Test
    void rendersEmptyAssessmentToMarkdownAndPdfWithoutUnreplacedPlaceholders() throws Exception {
        ScanResult empty = new ScanResult();
        empty.setId("empty-scan-12345678");
        empty.setTarget(new ScanTarget("https://clean.example.local/"));
        empty.setOrigin(URI.create("https://clean.example.local"));
        empty.setTimestamp(LocalDateTime.of(2026, 11, 28, 12, 0));
        empty.setStatus(ScanStatus.COMPLETE);
        empty.setPolicy(ScanPolicy.safeDefaults());

        ReportService service = new ReportService();
        Path md = tempDir.resolve("empty.md");
        Path pdf = tempDir.resolve("empty.pdf");
        service.export(empty, md);
        service.export(empty, pdf);

        String markdown = Files.readString(md, StandardCharsets.UTF_8);
        assertTrue(markdown.contains("https://clean.example.local/"));
        assertFalse(markdown.contains("{{"));
        assertTrue(Files.size(pdf) > 1000);
        try (PDDocument doc = PDDocument.load(pdf.toFile())) {
            assertTrue(doc.getNumberOfPages() >= 1);
        }
    }

    @Test
    void rendersAllSeveritiesEscapesHtmlAndPaginatesLongEvidenceIntoPdf() throws Exception {
        ScanResult result = new ScanResult();
        result.setId("full-scan-12345678");
        result.setTarget(new ScanTarget("https://app.example.local/"));
        result.setOrigin(URI.create("https://app.example.local"));
        result.setTimestamp(LocalDateTime.of(2026, 11, 28, 13, 30));
        result.setScanDurationMillis(2450);
        result.setStatus(ScanStatus.COMPLETE_WITH_WARNINGS);
        result.setRequestCount(18);
        result.setPolicy(ScanPolicy.safeDefaults());
        result.setTechnologies(List.of(
                new Technology("Express", "4.18.2", TechnologyType.FRAMEWORK, 90, "X-Powered-By: Express"),
                new Technology("Angular", "16.0.0", TechnologyType.FRAMEWORK, 95, "ng-version")
        ));
        result.setEndpoints(List.of(
                new Endpoint(URI.create("https://app.example.local/"), "GET", 0, EndpointSource.TARGET, null),
                new Endpoint(URI.create("https://app.example.local/search?q=1"), "GET", 1, EndpointSource.LINK, URI.create("https://app.example.local/"))
        ));
        result.setModuleResults(List.of(
                new ModuleExecutionRecord("Security Headers", ModuleCategory.CONFIGURATION, ModuleExecutionOutcome.SUCCESS, 1, null),
                new ModuleExecutionRecord("Sensitive Endpoint Exposure", ModuleCategory.SAFE_ACTIVE, ModuleExecutionOutcome.FAILED, 0, "EOF reached")
        ));

        List<Finding> findings = new ArrayList<>();
        int i = 0;
        for (Severity sev : List.of(Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)) {
            Finding f = new Finding();
            f.setDefinitionId("VULN-TEST-00" + (++i));
            f.setTitle("Finding " + sev + " <script>alert(1)</script>");
            f.setCategory(VulnerabilityCategory.INFORMATION_DISCLOSURE);
            f.setSeverity(sev);
            f.setCvss(sev == Severity.CRITICAL ? 9.8 : 5.0);
            f.setConfidence(85);
            f.setStatus(sev == Severity.INFO ? FindingStatus.INFORMATIONAL : FindingStatus.POTENTIAL);
            f.setEndpoint("https://app.example.local/item?x=<img src=x onerror=alert(1)>");
            f.setParameter("x");
            f.setDescription("Observed <script>bad()</script> & long payload: " + "A".repeat(800));
            f.setEvidence(List.of(new Evidence(EvidenceType.CONTENT_PATTERN, "body",
                    "Snippet <tag> & " + "B".repeat(500), "Requires manual verification.")));
            f.setRecommendation("Escape output & enforce CSP.");
            f.setCwe(List.of("CWE-79"));
            findings.add(f);
        }
        result.setFindings(findings);

        ReportData data = new ReportDataBuilder().build(result);
        assertEquals(1, data.criticalCount());
        assertEquals(1, data.highCount());
        assertEquals(1, data.mediumCount());
        assertEquals(1, data.lowCount());
        assertEquals(1, data.infoCount());
        assertEquals(5, data.totalFindings());

        String md = new MarkdownReportRenderer().render(data);
        assertTrue(md.contains("**Table of Contents**"));
        assertFalse(md.contains("{{"));

        String xhtml = new HtmlReportRenderer().render(new MarkdownReportRenderer().render(data, true));
        assertFalse(xhtml.contains("<script>alert(1)</script>"));
        assertFalse(xhtml.contains("{{table_of_contents}}"));
        assertTrue(xhtml.contains("&lt;script&gt;"));
        assertTrue(xhtml.contains("class=\"toc\""));
        assertTrue(xhtml.contains("<bookmarks>"));

        ReportService service = new ReportService();
        Path mdPath = tempDir.resolve("full.md");
        Path pdfPath = tempDir.resolve("full.pdf");
        service.export(result, mdPath);
        service.export(result, pdfPath);

        assertTrue(Files.readString(mdPath, StandardCharsets.UTF_8).contains("POTENTIAL (Requires manual verification)"));
        try (PDDocument doc = PDDocument.load(pdfPath.toFile())) {
            assertTrue(doc.getNumberOfPages() >= 2, "Expected multi-page paginated PDF");
            var outline = doc.getDocumentCatalog().getDocumentOutline();
            assertTrue(outline != null && outline.getFirstChild() != null, "Expected PDF bookmarks outline");
            assertFalse(doc.getPage(0).getAnnotations().isEmpty(), "Expected clickable TOC link annotations");
        }
    }
}
