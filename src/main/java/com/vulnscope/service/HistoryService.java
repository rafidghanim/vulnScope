package com.vulnscope.service;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.vulnscope.model.ScanHistory;
import com.vulnscope.model.ScanResult;
import com.vulnscope.util.OriginUtil;
import com.vulnscope.util.LocalDateTimeAdapter;
import com.vulnscope.util.UriAdapter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.LocalDateTime;
import java.net.URI;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Persists completed scan snapshots as portable JSON in the user's VulnScope data directory.
 *
 * <p>Writes use a sibling temporary file followed by an atomic move where supported. Loading
 * restores derived ownership fields for older history shapes, sorts newest first, and returns an
 * empty list on a corrupt/unreadable file. Raw HTTP bodies and raw secrets are not members of
 * {@code ScanResult} and therefore are not serialized.</p>
 */
public class HistoryService {
    private static final Logger LOGGER = Logger.getLogger(HistoryService.class.getName());
    private static final int MAX_HISTORY = 200;
    private final Path historyFile;
    private final Gson gson;

    public HistoryService() { this(Path.of(System.getProperty("user.home"), ".vulnscope", "history.json")); }

    public HistoryService(Path historyFile) {
        this.historyFile = historyFile;
        this.gson = new GsonBuilder()
                .registerTypeAdapter(LocalDateTime.class, new LocalDateTimeAdapter())
                .registerTypeAdapter(URI.class, new UriAdapter())
                .setPrettyPrinting().create();
    }

    /** Loads at most the data present in the file and restores scan-owned relationships. */
    public synchronized List<ScanResult> load() {
        if (!Files.exists(historyFile)) return new ArrayList<>();
        try {
            ScanHistory history = gson.fromJson(Files.readString(historyFile, StandardCharsets.UTF_8), ScanHistory.class);
            List<ScanResult> scans = history == null ? new ArrayList<>() : new ArrayList<>(history.getScans());
            scans.forEach(this::restoreOwnership);
            scans.sort(Comparator.comparing(ScanResult::getTimestamp, Comparator.nullsLast(Comparator.reverseOrder())));
            return scans;
        } catch (IOException | RuntimeException ex) {
            LOGGER.log(Level.WARNING, "Unable to read scan history", ex);
            return new ArrayList<>();
        }
    }

    /** Upserts one result by scan ID and retains the newest 200 entries. */
    public synchronized void save(ScanResult result) throws IOException {
        List<ScanResult> scans = load();
        scans.removeIf(item -> item.getId() != null && item.getId().equals(result.getId()));
        scans.add(0, result);
        if (scans.size() > MAX_HISTORY) scans = new ArrayList<>(scans.subList(0, MAX_HISTORY));
        write(scans);
    }

    /** Removes one scan instance and rewrites history only when a matching ID exists. */
    public synchronized boolean deleteById(String resultId) throws IOException {
        if (resultId == null || resultId.isBlank()) return false;
        List<ScanResult> scans = load();
        boolean removed = scans.removeIf(item -> resultId.equals(item.getId()));
        if (removed) write(scans);
        return removed;
    }

    /** Updates one finding's lifecycle status inside a persisted scan and rewrites history atomically. */
    public synchronized boolean updateFindingStatus(String scanId, String findingId, com.vulnscope.model.FindingStatus newStatus) throws IOException {
        if (scanId == null || findingId == null || newStatus == null) return false;
        List<ScanResult> scans = load();
        for (ScanResult scan : scans) {
            if (!scanId.equals(scan.getId())) continue;
            for (com.vulnscope.model.Finding finding : scan.getFindings()) {
                if (findingId.equals(finding.getId())) {
                    finding.setStatus(newStatus);
                    write(scans);
                    return true;
                }
            }
        }
        return false;
    }

    private void write(List<ScanResult> scans) throws IOException {
        Files.createDirectories(historyFile.getParent());
        Path temporary = historyFile.resolveSibling(historyFile.getFileName() + ".tmp");
        ScanHistory history = new ScanHistory();
        history.setScans(scans);
        Files.writeString(temporary, gson.toJson(history), StandardCharsets.UTF_8);
        try { Files.move(temporary, historyFile, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE); }
        catch (java.nio.file.AtomicMoveNotSupportedException ex) { Files.move(temporary, historyFile, StandardCopyOption.REPLACE_EXISTING); }
    }

    /** Restores derived ownership fields for both current and pre-ownership history formats. */
    private void restoreOwnership(ScanResult scan) {
        if (scan == null) return;
        URI origin = scan.getOrigin();
        if (origin == null && scan.getTarget() != null) {
            try { origin = OriginUtil.normalizeOrigin(URI.create(scan.getTarget().getUrl())); }
            catch (RuntimeException ignored) { origin = null; }
            scan.setOrigin(origin);
        }
        final URI scanOrigin = origin;
        scan.getEndpoints().forEach(endpoint -> {
            if (endpoint.getOrigin() == null) endpoint.setOrigin(OriginUtil.normalizeOrigin(endpoint.getUri()));
            if (endpoint.getObservedUrls().isEmpty() && endpoint.getUri() != null) endpoint.setObservedUrls(List.of(endpoint.getUri()));
        });
        scan.getFindings().forEach(finding -> {
            if (finding.getScanId() == null) finding.setScanId(scan.getId());
            if (finding.getOrigin() == null) finding.setOrigin(scanOrigin);
        });
        scan.getSecretCandidates().forEach(candidate -> {
            if (candidate.getScanId() == null) candidate.setScanId(scan.getId());
            if (candidate.getOrigin() == null) candidate.setOrigin(scanOrigin);
            if (candidate.getSourceUrls().isEmpty() && candidate.getSourceUrl() != null) candidate.setSourceUrls(List.of(candidate.getSourceUrl()));
        });
    }

    public Path getHistoryFile() { return historyFile; }
}
