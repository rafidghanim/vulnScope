package com.vulnscope.service;

import com.vulnscope.model.Finding;
import com.vulnscope.model.ScanResult;
import java.util.List;

/** Returns findings owned by exactly one persisted scan instance. */
public class FindingQueryService {
    public List<Finding> forScan(List<ScanResult> scans, String scanId) {
        if (scans == null || scanId == null) return List.of();
        return scans.stream().filter(scan -> scanId.equals(scan.getId())).findFirst().map(ScanResult::getFindings).orElse(List.of());
    }
}
