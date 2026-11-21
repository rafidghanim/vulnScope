package com.vulnscope.service;

import com.vulnscope.model.ScanResult;
import com.vulnscope.model.SecretCandidate;
import java.util.List;

/** Returns sanitized secret candidates owned by exactly one persisted scan instance. */
public class ReconQueryService {
    public List<SecretCandidate> forScan(List<ScanResult> scans, String scanId) {
        if (scans == null || scanId == null) return List.of();
        return scans.stream().filter(scan -> scanId.equals(scan.getId())).findFirst().map(ScanResult::getSecretCandidates).orElse(List.of());
    }
}
