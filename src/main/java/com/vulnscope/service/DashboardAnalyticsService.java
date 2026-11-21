package com.vulnscope.service;

import com.vulnscope.model.Finding;
import com.vulnscope.model.ScanResult;
import com.vulnscope.model.Severity;
import com.vulnscope.model.Technology;
import com.vulnscope.model.Vulnerability;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Pure aggregation service projecting persisted {@link ScanResult} records into dashboard chart
 * datasets without mutating scan history or depending on JavaFX.
 */
public class DashboardAnalyticsService {
    public record DailyCount(LocalDate date, int count) { }

    public record TechnologyCount(String name, int assessmentCount) { }

    public static final class SeverityBreakdown {
        private final Map<Severity, Integer> counts;
        private final int total;

        public SeverityBreakdown(Map<Severity, Integer> counts, int total) {
            this.counts = counts;
            this.total = total;
        }

        public int count(Severity severity) { return counts.getOrDefault(severity, 0); }
        public int total() { return total; }
        public double percentage(Severity severity) { return total == 0 ? 0.0 : (count(severity) * 100.0) / total; }
    }

    /** Aggregates actual scan counts per day over the inclusive {@code days}-day window ending on {@code today}. */
    public List<DailyCount> scanActivity(List<ScanResult> scans, int days, LocalDate today) {
        int window = Math.max(1, days);
        LocalDate end = today == null ? LocalDate.now() : today;
        LocalDate start = end.minusDays(window - 1L);
        Map<LocalDate, Integer> counts = initializeDailyBuckets(start, window);

        if (scans != null) {
            for (ScanResult scan : scans) {
                if (scan == null || scan.getTimestamp() == null) continue;
                LocalDate date = scan.getTimestamp().toLocalDate();
                if (!date.isBefore(start) && !date.isAfter(end)) {
                    counts.merge(date, 1, Integer::sum);
                }
            }
        }
        return toDailyList(counts);
    }

    /**
     * Counts newly discovered unique findings per day across chronologically ordered scans.
     * Repeated scans of the same origin with identical finding fingerprints are not double-counted.
     */
    public List<DailyCount> vulnerabilityTrend(List<ScanResult> scans, int days, LocalDate today) {
        int window = Math.max(1, days);
        LocalDate end = today == null ? LocalDate.now() : today;
        LocalDate start = end.minusDays(window - 1L);
        Map<LocalDate, Integer> counts = initializeDailyBuckets(start, window);
        if (scans == null || scans.isEmpty()) return toDailyList(counts);

        List<ScanResult> chronological = scans.stream()
                .filter(s -> s != null && s.getTimestamp() != null)
                .sorted(Comparator.comparing(ScanResult::getTimestamp))
                .toList();

        Set<String> seenFingerprints = new HashSet<>();
        for (ScanResult scan : chronological) {
            LocalDate date = scan.getTimestamp().toLocalDate();
            int newlyDiscovered = 0;
            String originKey = scan.getOrigin() != null
                    ? scan.getOrigin().toString().toLowerCase(Locale.ROOT)
                    : (scan.getTarget() != null && scan.getTarget().getUrl() != null ? scan.getTarget().getUrl().toLowerCase(Locale.ROOT) : "");

            if (!scan.getFindings().isEmpty()) {
                for (Finding finding : scan.getFindings()) {
                    if (finding == null) continue;
                    String key = originKey + "|" + finding.fingerprintKey();
                    if (seenFingerprints.add(key)) newlyDiscovered++;
                }
            } else if (scan.getVulnerabilities() != null) {
                for (Vulnerability vuln : scan.getVulnerabilities()) {
                    if (vuln == null) continue;
                    String product = vuln.getProduct() == null ? "" : vuln.getProduct().toLowerCase(Locale.ROOT);
                    String id = vuln.getCveId() == null ? "" : vuln.getCveId().toLowerCase(Locale.ROOT);
                    if (seenFingerprints.add(originKey + "|" + id + "|" + product)) newlyDiscovered++;
                }
            }

            if (newlyDiscovered > 0 && !date.isBefore(start) && !date.isAfter(end)) {
                counts.merge(date, newlyDiscovered, Integer::sum);
            }
        }
        return toDailyList(counts);
    }

    /** Aggregates persisted findings (or legacy vulnerabilities) by severity across all scans. */
    public SeverityBreakdown severityDistribution(List<ScanResult> scans) {
        Map<Severity, Integer> counts = new EnumMap<>(Severity.class);
        for (Severity s : Severity.values()) counts.put(s, 0);
        int total = 0;

        if (scans != null) {
            for (ScanResult scan : scans) {
                if (scan == null) continue;
                if (!scan.getFindings().isEmpty()) {
                    for (Finding finding : scan.getFindings()) {
                        if (finding == null) continue;
                        Severity sev = finding.getSeverity() == null ? Severity.INFO : finding.getSeverity();
                        counts.merge(sev, 1, Integer::sum);
                        total++;
                    }
                } else if (scan.getVulnerabilities() != null) {
                    for (Vulnerability vuln : scan.getVulnerabilities()) {
                        if (vuln == null) continue;
                        Severity sev = vuln.getSeverity() == null ? Severity.INFO : vuln.getSeverity();
                        counts.merge(sev, 1, Integer::sum);
                        total++;
                    }
                }
            }
        }
        return new SeverityBreakdown(counts, total);
    }

    /**
     * Counts how many distinct assessments detected each technology (unique per scan),
     * returning up to {@code limit} technologies sorted descending by count.
     */
    public List<TechnologyCount> topTechnologies(List<ScanResult> scans, int limit) {
        if (scans == null || scans.isEmpty() || limit <= 0) return List.of();
        Map<String, String> displayNames = new HashMap<>();
        Map<String, Integer> counts = new HashMap<>();

        for (ScanResult scan : scans) {
            if (scan == null || scan.getTechnologies() == null) continue;
            Set<String> seenInScan = new HashSet<>();
            for (Technology tech : scan.getTechnologies()) {
                if (tech == null || tech.getName() == null || tech.getName().isBlank()) continue;
                String norm = tech.getName().trim().toLowerCase(Locale.ROOT);
                displayNames.putIfAbsent(norm, tech.getName().trim());
                if (seenInScan.add(norm)) {
                    counts.merge(norm, 1, Integer::sum);
                }
            }
        }

        return counts.entrySet().stream()
                .map(e -> new TechnologyCount(displayNames.get(e.getKey()), e.getValue()))
                .sorted(Comparator.comparingInt(TechnologyCount::assessmentCount).reversed()
                        .thenComparing(TechnologyCount::name, String.CASE_INSENSITIVE_ORDER))
                .limit(limit)
                .toList();
    }

    private Map<LocalDate, Integer> initializeDailyBuckets(LocalDate start, int days) {
        Map<LocalDate, Integer> buckets = new LinkedHashMap<>();
        for (int i = 0; i < days; i++) buckets.put(start.plusDays(i), 0);
        return buckets;
    }

    private List<DailyCount> toDailyList(Map<LocalDate, Integer> buckets) {
        List<DailyCount> list = new ArrayList<>(buckets.size());
        buckets.forEach((date, count) -> list.add(new DailyCount(date, count)));
        return list;
    }
}
