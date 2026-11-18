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

/**
 * Verifies horizontal object-level authorization only when two explicit test account contexts
 * and a controlled test-object marker are provisioned. Never accesses other users' data.
 */
public class IdorVerifier implements VulnerabilityVerifier {
    private final HttpService httpService;

    public IdorVerifier(HttpService httpService) {
        this.httpService = httpService;
    }

    @Override public String getName() { return "IDOR Dual-Context Verifier"; }

    @Override
    public boolean supports(Finding finding, ScanContext context) {
        return httpService != null && finding != null
                && ((finding.getCwe() != null && finding.getCwe().contains("CWE-639"))
                || "VULNSCOPE-IDOR-001".equals(finding.getDefinitionId()));
    }

    @Override
    public VerificationResult verify(Finding finding, ScanContext context) {
        VerificationConfig cfg = context.getVerificationConfig();
        if (!cfg.hasDualAuthContext() || cfg.getControlledObjectMarker() == null || cfg.getControlledObjectMarker().isBlank()) {
            return VerificationResult.inconclusive(
                    "Authenticated IDOR verification skipped: explicit dual test account context and controlled object marker are not configured.");
        }
        URI endpoint = ProbeUriBuilder.parseEndpointUri(finding);
        if (endpoint == null) return VerificationResult.inconclusive("Invalid endpoint URI for IDOR verification.");

        try {
            HttpResponseData ownerResp = ProbeUriBuilder.executeGet(httpService, endpoint, context, true, cfg.getPrimaryAuthHeaders());
            String ownerBody = ownerResp.getBody() == null ? "" : ownerResp.getBody();
            if (ownerResp.getStatusCode() != 200 || !ownerBody.contains(cfg.getControlledObjectMarker())) {
                return VerificationResult.inconclusive("Primary test account could not retrieve its own controlled test object.");
            }

            HttpResponseData peerResp = ProbeUriBuilder.executeGet(httpService, endpoint, context, true, cfg.getSecondaryAuthHeaders());
            String peerBody = peerResp.getBody() == null ? "" : peerResp.getBody();
            if (peerResp.getStatusCode() == 200 && peerBody.contains(cfg.getControlledObjectMarker())) {
                return VerificationResult.of(VerificationStatus.VERIFIED, 92,
                        List.of(new Evidence(EvidenceType.STATUS_CODE, endpoint.getPath(),
                                "Secondary test account accessed primary test object (HTTP 200)",
                                "Controlled dual-account test confirmed missing object-level authorization.")),
                        "Verified object-level authorization bypass between explicitly configured test accounts.");
            }

            return VerificationResult.of(VerificationStatus.NOT_REPRODUCIBLE, 30,
                    List.of(new Evidence(EvidenceType.STATUS_CODE, endpoint.getPath(),
                            "Secondary test account denied (HTTP " + peerResp.getStatusCode() + ")",
                            "Access control blocked secondary test account from reading primary test object.")),
                    "Object-level access control enforced for secondary test account.");
        } catch (ScanException ex) {
            return VerificationResult.inconclusive("IDOR verification stopped safely: " + ex.getMessage());
        }
    }
}
