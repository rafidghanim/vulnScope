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
import java.util.UUID;

/**
 * Verifies SSRF strictly against an explicitly configured tester-controlled callback URI.
 * Never probes cloud metadata endpoints, internal networks, or unauthorized third-party services.
 */
public class SsrfVerifier implements VulnerabilityVerifier {
    private final HttpService httpService;

    public SsrfVerifier(HttpService httpService) {
        this.httpService = httpService;
    }

    @Override public String getName() { return "SSRF Controlled Callback Verifier"; }

    @Override
    public boolean supports(Finding finding, ScanContext context) {
        return httpService != null && finding != null
                && ((finding.getCwe() != null && finding.getCwe().contains("CWE-918"))
                || "VULNSCOPE-SSRF-001".equals(finding.getDefinitionId()));
    }

    @Override
    public VerificationResult verify(Finding finding, ScanContext context) {
        VerificationConfig cfg = context.getVerificationConfig();
        if (cfg.getSsrfCallbackUri() == null) {
            return VerificationResult.inconclusive("SSRF verification skipped: no tester-controlled callback URI configured.");
        }
        URI endpoint = ProbeUriBuilder.parseEndpointUri(finding);
        if (endpoint == null || finding.getParameter() == null || finding.getParameter().isBlank()) {
            return VerificationResult.inconclusive("Missing endpoint or parameter for SSRF verification.");
        }

        String token = "vsc-" + UUID.randomUUID().toString().substring(0, 8);
        URI callbackWithToken = ProbeUriBuilder.withQueryParam(cfg.getSsrfCallbackUri(), "vsc_token", token);
        URI probeUri = callbackWithToken == null ? null
                : ProbeUriBuilder.withQueryParam(endpoint, finding.getParameter(), callbackWithToken.toString());
        if (probeUri == null) return VerificationResult.inconclusive("Unable to build SSRF verification URI.");

        try {
            HttpResponseData response = ProbeUriBuilder.executeGet(httpService, probeUri, context, true, Map.of());
            boolean callbackObserved = cfg.getSsrfCallbackVerifier() != null && cfg.getSsrfCallbackVerifier().test(token);
            if (callbackObserved) {
                return VerificationResult.of(VerificationStatus.VERIFIED, 92,
                        List.of(new Evidence(EvidenceType.HEADER, endpoint.getPath(),
                                "Controlled SSRF callback observed (token " + token + ")",
                                "Target initiated an outbound request to the tester-controlled callback endpoint (HTTP " + response.getStatusCode() + ").")),
                        "Verified SSRF against tester-controlled callback endpoint.");
            }
            if (cfg.getSsrfCallbackVerifier() == null) {
                return VerificationResult.inconclusive("SSRF probe sent to controlled callback URI, but no callback verification listener was configured.");
            }
            return VerificationResult.of(VerificationStatus.NOT_REPRODUCIBLE, 35,
                    List.of(new Evidence(EvidenceType.STATUS_CODE, endpoint.getPath(),
                            "No callback observed (HTTP " + response.getStatusCode() + ")",
                            "Controlled callback listener did not observe the probe token.")),
                    "SSRF callback was not observed at the controlled endpoint.");
        } catch (ScanException ex) {
            return VerificationResult.inconclusive("SSRF verification stopped safely: " + ex.getMessage());
        }
    }
}
