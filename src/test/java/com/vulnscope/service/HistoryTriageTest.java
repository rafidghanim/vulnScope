package com.vulnscope.service;

import com.vulnscope.model.Finding;
import com.vulnscope.model.FindingStatus;
import com.vulnscope.model.ScanResult;
import com.vulnscope.model.ScanStatus;
import com.vulnscope.model.ScanTarget;
import com.vulnscope.model.Severity;
import com.vulnscope.model.VerificationStatus;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HistoryTriageTest {

    @TempDir
    Path tempDir;

    @Test
    void persistsFindingTriageStatusUpdatesWithoutLosingVerificationMetadata() throws Exception {
        HistoryService history = new HistoryService(tempDir.resolve("history.json"));

        Finding finding = new Finding();
        finding.setId("f-1");
        finding.setDefinitionId("VULNSCOPE-REFLECT-001");
        finding.setTitle("Reflected Input with Unencoded HTML Delimiters");
        finding.setSeverity(Severity.INFO);
        finding.setConfidence(85);
        finding.setStatus(FindingStatus.POTENTIAL);
        finding.setVerificationStatus(VerificationStatus.VERIFIED);
        finding.setHttpMethod("GET");
        finding.setEndpoint("http://example.local/search?q=a");
        finding.setParameter("q");

        ScanResult result = new ScanResult();
        result.setId("scan-1");
        result.setTarget(new ScanTarget("http://example.local"));
        result.setTimestamp(LocalDateTime.now());
        result.setStatus(ScanStatus.COMPLETE);
        result.setFindings(List.of(finding));

        history.save(result);
        assertTrue(history.updateFindingStatus("scan-1", "f-1", FindingStatus.FALSE_POSITIVE));
        assertFalse(history.updateFindingStatus("scan-1", "missing", FindingStatus.MANUALLY_CONFIRMED));

        List<ScanResult> reloaded = history.load();
        assertEquals(1, reloaded.size());
        Finding loadedFinding = reloaded.getFirst().getFindings().getFirst();
        assertEquals(FindingStatus.FALSE_POSITIVE, loadedFinding.getStatus());
        assertEquals(VerificationStatus.VERIFIED, loadedFinding.getVerificationStatus());
        assertEquals("GET", loadedFinding.getHttpMethod());
    }
}
