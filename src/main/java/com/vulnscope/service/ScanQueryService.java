package com.vulnscope.service;

import com.vulnscope.model.ScanResult;
import com.vulnscope.util.OriginUtil;
import java.net.URI;
import java.util.Comparator;
import java.util.List;

/** Stateless queries for ordering scans, deriving origins, and resolving shared selection. */
public class ScanQueryService {
    public List<ScanResult> ordered(List<ScanResult> scans) {
        return scans == null ? List.of() : scans.stream().sorted(Comparator.comparing(ScanResult::getTimestamp,
                Comparator.nullsLast(Comparator.reverseOrder()))).toList();
    }
    public URI origin(ScanResult scan) {
        if (scan == null) return null;
        if (scan.getOrigin() != null) return scan.getOrigin();
        try { return OriginUtil.normalizeOrigin(URI.create(scan.getTarget().getUrl())); }
        catch (RuntimeException ex) { return null; }
    }
    public ScanResult selected(List<ScanResult> scans, String scanId) {
        List<ScanResult> ordered = ordered(scans);
        if (ordered.isEmpty()) return null;
        if (scanId == null) return ordered.getFirst();
        return ordered.stream().filter(scan -> scanId.equals(scan.getId())).findFirst().orElse(ordered.getFirst());
    }
}
