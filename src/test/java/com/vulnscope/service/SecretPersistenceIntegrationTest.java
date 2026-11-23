package com.vulnscope.service;

import static org.junit.jupiter.api.Assertions.*;

import com.vulnscope.model.ScanResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SecretPersistenceIntegrationTest {
    private static final String RAW_API_KEY = "VULNSCOPEDEMO1234567890";
    private static final String RAW_CLIENT_SECRET = "DEMOSECRET123456789ABCDE";
    @TempDir Path temporaryDirectory;

    @Test void scanAssetsReconReportsAndHistoryRoundTripWithoutPlaintextSecrets() throws Exception {
        List<ScanResult> scans = new ServiceRegistry().getScanEngine().demoScans(ScanObserver.none(), () -> false);
        HistoryService history = new HistoryService(temporaryDirectory.resolve("history.json"));
        for (ScanResult scan : scans) history.save(scan);

        List<ScanResult> restored = history.load();
        ScanResult test = restored.stream().filter(scan -> scan.getOrigin().toString().equals("https://test.local")).findFirst().orElseThrow();
        ScanResult demo = restored.stream().filter(scan -> scan.getOrigin().toString().equals("https://demo.local")).findFirst().orElseThrow();
        assertTrue(test.getEndpoints().stream().anyMatch(endpoint -> "/leet".equals(endpoint.getUri().getPath())));
        assertTrue(test.getEndpoints().stream().anyMatch(endpoint -> "/assets/app.js".equals(endpoint.getUri().getPath())));
        assertEquals(2, test.getSecretCandidates().size());
        assertTrue(demo.getSecretCandidates().isEmpty());
        assertTrue(demo.getEndpoints().stream().noneMatch(endpoint -> "/leet".equals(endpoint.getUri().getPath())));

        Path textReport = temporaryDirectory.resolve("assessment.txt");
        Path jsonReport = temporaryDirectory.resolve("assessment.json");
        ReportService reports = new ReportService();
        reports.export(test, textReport);
        reports.export(test, jsonReport);
        assertSanitized(Files.readString(history.getHistoryFile()));
        assertSanitized(Files.readString(textReport));
        assertSanitized(Files.readString(jsonReport));
    }

    private void assertSanitized(String persisted) {
        assertFalse(persisted.contains(RAW_API_KEY));
        assertFalse(persisted.contains(RAW_CLIENT_SECRET));
        assertTrue(persisted.contains("VULN") || persisted.contains("DEMO"));
    }
}
