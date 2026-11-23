package com.vulnscope.service;

import static org.junit.jupiter.api.Assertions.*;
import com.vulnscope.model.ScanResult;
import com.vulnscope.model.ScanStatus;
import com.vulnscope.model.VulnerabilityCategory;
import java.util.List;
import org.junit.jupiter.api.Test;

class ScanEngineDemoTest {
    @Test void demoProducesExpectedFingerprintAndPotentialMatches() {
        ScanEngine engine = new ServiceRegistry().getScanEngine();

        ScanResult result = engine.demoScan();

        assertEquals(ScanStatus.COMPLETE, result.getStatus());
        assertEquals(200, result.getHttpStatus());
        assertTrue(result.getTechnologies().stream().map(t -> t.getName()).toList()
                .containsAll(java.util.List.of("Apache HTTP Server", "PHP", "WordPress")));
        assertTrue(result.getFindings().size() >= 8);
        assertTrue(result.getFindings().stream().noneMatch(v -> v.getStatus().name().contains("CONFIRMED")));
        assertTrue(result.getEndpoints().size() >= 4);
        assertEquals(2, result.getSecretCandidates().size());
        assertTrue(result.getFindings().stream().anyMatch(f -> f.getCategory() == VulnerabilityCategory.SECRET_EXPOSURE));
        assertTrue(result.getSecretCandidates().stream().allMatch(candidate ->
                !candidate.getMaskedValue().contains("VULNSCOPEDEMO1234567890")
                        && !candidate.toString().contains("DEMOSECRET123456789ABCDE")));
    }

    @Test void offlineWorkspaceKeepsTheTwoDemoSitesIndependent() {
        ScanEngine engine = new ServiceRegistry().getScanEngine();
        List<ScanResult> scans = engine.demoScans(ScanObserver.none(), () -> false);

        assertEquals(2, scans.size());
        ScanResult test = scans.stream().filter(scan -> scan.getOrigin().toString().equals("https://test.local")).findFirst().orElseThrow();
        ScanResult demo = scans.stream().filter(scan -> scan.getOrigin().toString().equals("https://demo.local")).findFirst().orElseThrow();
        assertTrue(test.getEndpoints().stream().anyMatch(endpoint -> endpoint.getUri().getPath().equals("/assets/app.js")));
        assertEquals(2, test.getSecretCandidates().size());
        assertTrue(demo.getEndpoints().stream().anyMatch(endpoint -> endpoint.getUri().getPath().equals("/admin")));
        assertTrue(demo.getSecretCandidates().isEmpty());
        assertNotEquals(test.getId(), demo.getId());
    }
}
