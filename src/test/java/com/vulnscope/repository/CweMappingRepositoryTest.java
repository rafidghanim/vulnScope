package com.vulnscope.repository;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vulnscope.model.Finding;
import com.vulnscope.model.FindingStatus;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.ScanResult;
import com.vulnscope.model.ScanStatus;
import com.vulnscope.model.ScanTarget;
import com.vulnscope.model.Severity;
import com.vulnscope.model.VulnerabilityCategory;
import com.vulnscope.reporting.MarkdownReportRenderer;
import com.vulnscope.reporting.ReportData;
import com.vulnscope.reporting.ReportDataBuilder;
import java.net.URI;
import java.time.LocalDateTime;
import java.util.List;
import org.junit.jupiter.api.Test;

class CweMappingRepositoryTest {
    private final CweMappingRepository repository = new CweMappingRepository();

    @Test
    void loadsCatalogAndValidatesAllRegistryMappings() {
        assertFalse(repository.getCatalog().isEmpty());
        assertFalse(repository.getMappings().isEmpty());
        assertTrue(repository.getCatalog().containsKey("CWE-209"));

        for (CweMappingRepository.CweMappingEntry entry : repository.getMappings().values()) {
            List<String> errors = repository.validateMapping(entry);
            assertTrue(errors.isEmpty(), "Unexpected validation errors for " + entry.findingId + ": " + errors);
        }
    }

    @Test
    void rejectsInvalidViewCategoryProhibitedAndNameMismatchedMappings() {
        CweMappingRepository.CweMappingEntry invalidId = entry("TEST-1", "CWE-XXX", "Bad", CweMappingRepository.MappingStatus.REVIEWED, "HIGH", "ALLOWED");
        assertFalse(repository.validateMapping(invalidId).isEmpty());

        CweMappingRepository.CweMappingEntry viewId = entry("TEST-2", "CWE-699", "Software Development", CweMappingRepository.MappingStatus.REVIEWED, "HIGH", "ALLOWED");
        assertTrue(repository.validateMapping(viewId).stream().anyMatch(e -> e.contains("View")));

        CweMappingRepository.CweMappingEntry prohibited = entry("TEST-3", "CWE-209", "Generation of Error Message Containing Sensitive Information",
                CweMappingRepository.MappingStatus.REVIEWED, "HIGH", "PROHIBITED");
        assertTrue(repository.validateMapping(prohibited).stream().anyMatch(e -> e.contains("PROHIBITED")));

        CweMappingRepository.CweMappingEntry discouraged = entry("TEST-4", "CWE-209", "Generation of Error Message Containing Sensitive Information",
                CweMappingRepository.MappingStatus.REVIEWED, "HIGH", "DISCOURAGED");
        assertTrue(repository.validateMapping(discouraged).stream().anyMatch(e -> e.contains("DISCOURAGED")));

        CweMappingRepository.CweMappingEntry wrongName = entry("TEST-5", "CWE-209", "Wrong Name",
                CweMappingRepository.MappingStatus.REVIEWED, "HIGH", "ALLOWED");
        assertTrue(repository.validateMapping(wrongName).stream().anyMatch(e -> e.contains("cweName mismatch")));

        CweMappingRepository.CweMappingEntry lowConfidence = entry("TEST-6", "CWE-209", "Generation of Error Message Containing Sensitive Information",
                CweMappingRepository.MappingStatus.REVIEWED, "LOW", "ALLOWED");
        assertTrue(repository.validateMapping(lowConfidence).stream().anyMatch(e -> e.contains("LOW confidence")));
    }

    @Test
    void resolvesReviewedMappingsAndDisplaysNotMappedForUnmappedOrNeedsReview() {
        String errCwe = repository.resolveDisplayCwe("VULNSCOPE-ERROR-002");
        assertEquals("CWE-209 — Generation of Error Message Containing Sensitive Information", errCwe);
        assertNotEquals("VULNSCOPE-ERROR-002", errCwe);

        assertEquals("CWE-548 — Exposure of Information Through Directory Listing",
                repository.resolveDisplayCwe("VULNSCOPE-DIR-001"));

        assertEquals("CWE-601 — URL Redirection to Untrusted Site",
                repository.resolveDisplayCwe("VULNSCOPE-REDIRECT-001"));
        assertEquals("CWE-79 — Improper Neutralization of Input During Web Page Generation",
                repository.resolveDisplayCwe("VULNSCOPE-REFLECT-001"));
        assertEquals("CWE-1336 — Improper Neutralization of Special Elements Used in a Template Engine",
                repository.resolveDisplayCwe("VULNSCOPE-SSTI-001"));
        assertEquals("CWE-89 — Improper Neutralization of Special Elements used in an SQL Command",
                repository.resolveDisplayCwe("VULNSCOPE-SQLI-001"));
        assertEquals("CWE-942 — Permissive Cross-domain Policy with Untrusted Domains",
                repository.resolveDisplayCwe("VULNSCOPE-CORS-002"));

        assertEquals(CweMappingRepository.NOT_MAPPED, repository.resolveDisplayCwe("VULNSCOPE-HEADER-001"));
        assertEquals(CweMappingRepository.NOT_MAPPED, repository.resolveDisplayCwe("VULNSCOPE-INFO-001"));
        assertEquals(CweMappingRepository.NOT_MAPPED, repository.resolveDisplayCwe("UNKNOWN-ID"));
    }

    @Test
    void reportRendererDoesNotInventCweValuesForUnmappedFindings() throws Exception {
        Finding unmapped = new Finding();
        unmapped.setDefinitionId("VULNSCOPE-HEADER-001");
        unmapped.setTitle("Missing Security Header");
        unmapped.setCategory(VulnerabilityCategory.SECURITY_MISCONFIGURATION);
        unmapped.setSeverity(Severity.LOW);
        unmapped.setConfidence(75);
        unmapped.setStatus(FindingStatus.INFORMATIONAL);
        unmapped.setEndpoint("https://example.local/");
        unmapped.setCwe(List.of("CWE-79")); // Raw unreviewed CWE must not be published when registry marks UNMAPPED

        Finding mapped = new Finding();
        mapped.setDefinitionId("VULNSCOPE-ERROR-002");
        mapped.setTitle("Database Error Disclosure");
        mapped.setCategory(VulnerabilityCategory.INFORMATION_DISCLOSURE);
        mapped.setSeverity(Severity.MEDIUM);
        mapped.setConfidence(90);
        mapped.setStatus(FindingStatus.POTENTIAL);
        mapped.setEndpoint("https://example.local/api");

        ScanResult result = new ScanResult();
        result.setId("cwe-report-test");
        result.setTarget(new ScanTarget("https://example.local/"));
        result.setOrigin(URI.create("https://example.local"));
        result.setTimestamp(LocalDateTime.of(2026, 11, 28, 14, 0));
        result.setStatus(ScanStatus.COMPLETE);
        result.setPolicy(ScanPolicy.safeDefaults());
        result.setFindings(List.of(unmapped, mapped));

        ReportData data = new ReportDataBuilder().build(result);
        String markdown = new MarkdownReportRenderer(repository).render(data);
        assertTrue(markdown.contains(CweMappingRepository.NOT_MAPPED));
        assertTrue(markdown.contains("CWE-209 — Generation of Error Message Containing Sensitive Information"));
        assertFalse(markdown.contains("| CWE | CWE-79 |"));
    }

    private CweMappingRepository.CweMappingEntry entry(String findingId, String cweId, String cweName,
                                                       CweMappingRepository.MappingStatus status, String confidence, String label) {
        CweMappingRepository.CweMappingEntry e = new CweMappingRepository.CweMappingEntry();
        e.findingId = findingId;
        e.cweId = cweId;
        e.cweName = cweName;
        e.mappingStatus = status;
        e.confidence = confidence;
        e.justification = "Test justification";
        e.mitreMappingLabel = label;
        return e;
    }
}
