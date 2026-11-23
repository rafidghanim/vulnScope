package com.vulnscope.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vulnscope.model.Finding;
import com.vulnscope.model.ScanResult;
import com.vulnscope.model.ScanTarget;
import com.vulnscope.model.Severity;
import com.vulnscope.model.Technology;
import com.vulnscope.model.TechnologyType;
import java.net.URI;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.List;
import org.junit.jupiter.api.Test;

class DashboardAnalyticsServiceTest {
    private final DashboardAnalyticsService analytics = new DashboardAnalyticsService();

    @Test
    void handlesEmptyAndNullDatasetsSafely() {
        LocalDate today = LocalDate.of(2026, 11, 28);
        assertEquals(7, analytics.scanActivity(null, 7, today).size());
        assertTrue(analytics.scanActivity(List.of(), 7, today).stream().allMatch(d -> d.count() == 0));
        assertEquals(30, analytics.vulnerabilityTrend(List.of(), 30, today).size());
        assertEquals(0, analytics.severityDistribution(null).total());
        assertEquals(0.0, analytics.severityDistribution(List.of()).percentage(Severity.CRITICAL));
        assertTrue(analytics.topTechnologies(List.of(), 6).isEmpty());
    }

    @Test
    void aggregatesScanActivityAndFiltersSevenAndThirtyDayWindows() {
        LocalDate today = LocalDate.of(2026, 11, 28);
        ScanResult todayScan = scan("https://a.local", today.atTime(10, 0), List.of(), List.of());
        ScanResult day10Scan = scan("https://a.local", today.minusDays(10).atTime(12, 0), List.of(), List.of());
        ScanResult oldScan = scan("https://a.local", today.minusDays(40).atTime(9, 0), List.of(), List.of());

        List<ScanResult> scans = List.of(todayScan, day10Scan, oldScan);
        List<DashboardAnalyticsService.DailyCount> seven = analytics.scanActivity(scans, 7, today);
        assertEquals(7, seven.size());
        assertEquals(1, seven.stream().mapToInt(DashboardAnalyticsService.DailyCount::count).sum());

        List<DashboardAnalyticsService.DailyCount> thirty = analytics.scanActivity(scans, 30, today);
        assertEquals(30, thirty.size());
        assertEquals(2, thirty.stream().mapToInt(DashboardAnalyticsService.DailyCount::count).sum());
    }

    @Test
    void deduplicatesRepeatedFindingsInVulnerabilityTrendAndComputesSeverityAndTechCounts() {
        LocalDate today = LocalDate.of(2026, 11, 28);
        Finding f1 = finding("VULNSCOPE-HEADER-001", "https://a.local/", Severity.MEDIUM);
        Finding f2 = finding("VULNSCOPE-CORS-001", "https://a.local/", Severity.HIGH);
        Finding f3 = finding("VULNSCOPE-EXPOSED-001", "https://a.local/metrics", Severity.CRITICAL);

        Technology express = new Technology("Express", "4.18", TechnologyType.FRAMEWORK, 90, "X-Powered-By: Express");
        Technology angular = new Technology("Angular", "16.0", TechnologyType.FRAMEWORK, 95, "ng-version");

        // Scan 1 (2 days ago): discovers f1 and f2
        ScanResult scan1 = scan("https://a.local", today.minusDays(2).atTime(10, 0), List.of(f1, f2), List.of(express, express));
        // Scan 2 (today): repeats f1 and f2, plus newly discovers f3
        ScanResult scan2 = scan("https://a.local", today.atTime(14, 0), List.of(f1, f2, f3), List.of(express, angular));

        List<DashboardAnalyticsService.DailyCount> trend = analytics.vulnerabilityTrend(List.of(scan2, scan1), 7, today);
        int totalUniqueNew = trend.stream().mapToInt(DashboardAnalyticsService.DailyCount::count).sum();
        assertEquals(3, totalUniqueNew);
        assertEquals(2, trend.stream().filter(d -> d.date().equals(today.minusDays(2))).findFirst().orElseThrow().count());
        assertEquals(1, trend.stream().filter(d -> d.date().equals(today)).findFirst().orElseThrow().count());

        DashboardAnalyticsService.SeverityBreakdown sev = analytics.severityDistribution(List.of(scan1, scan2));
        assertEquals(5, sev.total());
        assertEquals(2, sev.count(Severity.MEDIUM));
        assertEquals(2, sev.count(Severity.HIGH));
        assertEquals(1, sev.count(Severity.CRITICAL));
        assertEquals(20.0, sev.percentage(Severity.CRITICAL), 0.01);

        List<DashboardAnalyticsService.TechnologyCount> tech = analytics.topTechnologies(List.of(scan1, scan2), 6);
        assertEquals(2, tech.size());
        assertEquals("Express", tech.get(0).name());
        assertEquals(2, tech.get(0).assessmentCount());
        assertEquals("Angular", tech.get(1).name());
        assertEquals(1, tech.get(1).assessmentCount());
    }

    private ScanResult scan(String origin, LocalDateTime timestamp, List<Finding> findings, List<Technology> techs) {
        ScanResult result = new ScanResult();
        result.setOrigin(URI.create(origin));
        result.setTarget(new ScanTarget(origin + "/"));
        result.setTimestamp(timestamp);
        result.setFindings(findings);
        result.setTechnologies(techs);
        return result;
    }

    private Finding finding(String defId, String endpoint, Severity severity) {
        Finding f = new Finding();
        f.setDefinitionId(defId);
        f.setEndpoint(endpoint);
        f.setSeverity(severity);
        return f;
    }
}
