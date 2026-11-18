package com.vulnscope.verification;

import com.vulnscope.exception.ScanException;
import com.vulnscope.model.Evidence;
import com.vulnscope.model.EvidenceType;
import com.vulnscope.model.Finding;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.VerificationConfig;
import com.vulnscope.model.VerificationStatus;
import com.vulnscope.service.HttpService;
import java.net.URI;
import java.util.List;
import java.util.Map;

/**
 * Verifies path traversal only against an explicitly provisioned non-sensitive canary file.
 * Never requests OS or sensitive system files.
 */
public class PathTraversalVerifier implements VulnerabilityVerifier {
    private final HttpService httpService;

    public PathTraversalVerifier(HttpService httpService) {
        this.httpService = httpService;
    }

    @Override public String getName() { return "Path Traversal Canary Verifier"; }

    @Override
    public boolean supports(Finding finding, ScanContext context) {
        return httpService != null && finding != null
                && ((finding.getCwe() != null && (finding.getCwe().contains("CWE-22") || finding.getCwe().contains("CWE-98")))
                || "VULNSCOPE-TRAVERSAL-001".equals(finding.getDefinitionId())
                || "VULNSCOPE-LFI-001".equals(finding.getDefinitionId()));
    }

    @Override
    public VerificationResult verify(Finding finding, ScanContext context) {
        VerificationConfig cfg = context.getVerificationConfig();
        if (cfg.getPathTraversalCanaryPath() == null || cfg.getPathTraversalCanaryPath().isBlank()
                || cfg.getPathTraversalCanaryToken() == null || cfg.getPathTraversalCanaryToken().isBlank()) {
            if ("VULNSCOPE-LFI-001".equals(finding.getDefinitionId())
                    && finding.getVerificationStatus() == VerificationStatus.VERIFIED) {
                return VerificationResult.of(VerificationStatus.VERIFIED, finding.getConfidence(),
                        finding.getEvidence(), finding.getVerificationNotes());
            }
            return VerificationResult.inconclusive("Path traversal verification skipped: no explicit canary fixture configured.");
        }
        URI endpoint = ProbeUriBuilder.parseEndpointUri(finding);
        if (endpoint == null || finding.getParameter() == null || finding.getParameter().isBlank()) {
            return VerificationResult.inconclusive("Missing endpoint or parameter for path traversal verification.");
        }

        try {
            HttpResponseData base = ProbeUriBuilder.sendFindingProbe(
                    httpService, finding, endpoint, finding.getParameter(), "vulnscope-nonexistent-canary.txt", context);
            if (base == null) return VerificationResult.inconclusive("Unable to construct path traversal baseline request.");
            String baseBody = base.getBody() == null ? "" : base.getBody();
            if (baseBody.contains(cfg.getPathTraversalCanaryToken())) {
                return VerificationResult.inconclusive("Canary token already present in baseline response; traversal unverified.");
            }

            List<String> canaryVariants = cfg.getPathTraversalCanaryPath().contains("/")
                    ? List.of(cfg.getPathTraversalCanaryPath(), cfg.getPathTraversalCanaryPath().replace("/", "\\"))
                    : List.of(cfg.getPathTraversalCanaryPath());
            HttpResponseData lastProbe = null;
            for (String canary : canaryVariants) {
                HttpResponseData probe = ProbeUriBuilder.sendFindingProbe(
                        httpService, finding, endpoint, finding.getParameter(), canary, context);
                if (probe == null) continue;
                lastProbe = probe;
                String probeBody = probe.getBody() == null ? "" : probe.getBody();
                if (probe.getStatusCode() == 200 && probeBody.contains(cfg.getPathTraversalCanaryToken())) {
                    return VerificationResult.of(VerificationStatus.VERIFIED, 90,
                            List.of(new Evidence(EvidenceType.CONTENT_PATTERN, endpoint.getPath(),
                                    "Provisioned canary token retrieved via '" + finding.getParameter() + "' (" + canary + ")",
                                    "Controlled traversal probe returned HTTP 200 containing the provisioned canary marker.")),
                            "Verified path traversal against explicitly provisioned canary fixture.");
                }
            }

            int lastStatus = lastProbe == null ? 0 : lastProbe.getStatusCode();
            return VerificationResult.of(VerificationStatus.NOT_REPRODUCIBLE, 35,
                    List.of(new Evidence(EvidenceType.STATUS_CODE, endpoint.getPath(),
                            "Traversal canary probe returned HTTP " + lastStatus,
                            "Provisioned canary token was not returned.")),
                    "Path traversal could not be reproduced against the provisioned canary fixture.");
        } catch (ScanException ex) {
            return VerificationResult.inconclusive("Path traversal verification stopped safely: " + ex.getMessage());
        }
    }
}
