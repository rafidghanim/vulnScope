package com.vulnscope.verification;

import com.vulnscope.exception.ScanException;
import com.vulnscope.model.Evidence;
import com.vulnscope.model.EvidenceType;
import com.vulnscope.model.Finding;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.VerificationStatus;
import com.vulnscope.service.HttpService;
import java.net.URI;
import java.util.List;
import java.util.Map;

/**
 * Verifies Server-Side Template Injection using two independent harmless arithmetic expressions
 * without executing commands, accessing files, or running arbitrary code.
 */
public class SstiVerifier implements VulnerabilityVerifier {
    private static final String[][] ARITHMETIC_PAIRS = {
            {"{{7*191}}", "1337", "{{7*193}}", "1351"},
            {"${7*191}", "1337", "${7*193}", "1351"}
    };
    private final HttpService httpService;

    public SstiVerifier(HttpService httpService) {
        this.httpService = httpService;
    }

    @Override public String getName() { return "SSTI Arithmetic Verifier"; }

    @Override
    public boolean supports(Finding finding, ScanContext context) {
        return httpService != null && finding != null
                && ((finding.getCwe() != null && finding.getCwe().contains("CWE-1336"))
                || "VULNSCOPE-SSTI-001".equals(finding.getDefinitionId()));
    }

    @Override
    public VerificationResult verify(Finding finding, ScanContext context) {
        URI endpoint = ProbeUriBuilder.parseEndpointUri(finding);
        if (endpoint == null || finding.getParameter() == null || finding.getParameter().isBlank()) {
            return VerificationResult.inconclusive("Missing endpoint or parameter for SSTI verification.");
        }
        URI baseUri = ProbeUriBuilder.withQueryParam(endpoint, finding.getParameter(), "vulnscopePlain");
        if (baseUri == null) return VerificationResult.inconclusive("Unable to build SSTI baseline URI.");

        try {
            HttpResponseData base = ProbeUriBuilder.executeGet(httpService, baseUri, context, true, Map.of());
            String baseBody = base.getBody() == null ? "" : base.getBody();
            if (baseBody.contains("1337") || baseBody.contains("1351")) {
                return VerificationResult.inconclusive("Arithmetic marker values already appear in baseline response.");
            }

            for (String[] pair : ARITHMETIC_PAIRS) {
                if (!context.hasRemainingRequestBudget()) {
                    return VerificationResult.inconclusive("Request budget exhausted during SSTI verification.");
                }
                URI uri1 = ProbeUriBuilder.withQueryParam(endpoint, finding.getParameter(), pair[0]);
                URI uri2 = ProbeUriBuilder.withQueryParam(endpoint, finding.getParameter(), pair[2]);
                if (uri1 == null || uri2 == null) continue;

                HttpResponseData r1 = ProbeUriBuilder.executeGet(httpService, uri1, context, true, Map.of());
                String b1 = r1.getBody() == null ? "" : r1.getBody();
                if (!b1.contains(pair[1]) || b1.contains(pair[0])) continue;

                HttpResponseData r2 = ProbeUriBuilder.executeGet(httpService, uri2, context, true, Map.of());
                String b2 = r2.getBody() == null ? "" : r2.getBody();
                if (b2.contains(pair[3]) && !b2.contains(pair[2])) {
                    return VerificationResult.of(VerificationStatus.VERIFIED, 92,
                            List.of(new Evidence(EvidenceType.CONTENT_PATTERN, endpoint.getPath(),
                                    "Template arithmetic evaluated (" + pair[0] + " -> " + pair[1] + ", " + pair[2] + " -> " + pair[3] + ")",
                                    "Two independent harmless arithmetic expressions were evaluated server-side.")),
                            "Verified server-side template expression evaluation via harmless arithmetic probes.");
                }
            }

            return VerificationResult.of(VerificationStatus.NOT_REPRODUCIBLE, 35,
                    List.of(new Evidence(EvidenceType.CONTENT_PATTERN, endpoint.getPath(),
                            "Template arithmetic expressions were not evaluated",
                            "Harmless arithmetic expressions were either escaped or reflected literally.")),
                    "SSTI arithmetic evaluation could not be reproduced.");
        } catch (ScanException ex) {
            return VerificationResult.inconclusive("SSTI verification stopped safely: " + ex.getMessage());
        }
    }
}
