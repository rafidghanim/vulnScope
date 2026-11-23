package com.vulnscope.service;

import static org.junit.jupiter.api.Assertions.*;
import com.vulnscope.model.ScanResult;
import com.vulnscope.model.ScanStatus;
import com.vulnscope.model.ScanTarget;
import com.vulnscope.model.Endpoint;
import com.vulnscope.model.EndpointSource;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class HistoryAndReportServiceTest {
    @TempDir Path temporaryDirectory;

    @Test void roundTripsHistoryAndExportsBothFormats() throws Exception {
        ScanResult result = new ScanResult();
        result.setId("test-result");
        result.setTarget(new ScanTarget("https://example.local"));
        result.setTimestamp(LocalDateTime.of(2026, 1, 2, 3, 4));
        result.setStatus(ScanStatus.COMPLETE);
        result.setHttpStatus(200);
        result.setTechnologies(List.of());
        result.setVulnerabilities(List.of());
        result.setEndpoints(List.of(new Endpoint(URI.create("https://example.local/search?q=test"), "GET", 1, EndpointSource.LINK, URI.create("https://example.local"))));
        HistoryService history = new HistoryService(temporaryDirectory.resolve("history.json"));

        history.save(result);

        assertEquals(1, history.load().size());
        assertEquals("https://example.local", history.load().getFirst().getTarget().getUrl());
        assertEquals("https://example.local/search?q=test", history.load().getFirst().getEndpoints().getFirst().getUri().toString());
        assertEquals("https://example.local", history.load().getFirst().getOrigin().toString());
        assertEquals("https://example.local", history.load().getFirst().getEndpoints().getFirst().getOrigin().toString());
        ReportService reports = new ReportService();
        Path text = temporaryDirectory.resolve("report.txt");
        Path json = temporaryDirectory.resolve("report.json");
        reports.export(result, text);
        reports.export(result, json);
        assertTrue(Files.readString(text).contains("Potential vulnerability matches require manual verification"));
        assertTrue(Files.readString(json).contains("example.local"));
        assertTrue(history.deleteById("test-result"));
        assertTrue(history.load().isEmpty());
        assertFalse(history.deleteById("missing-result"));
    }
}
