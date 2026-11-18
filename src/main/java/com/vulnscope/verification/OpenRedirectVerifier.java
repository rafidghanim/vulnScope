package com.vulnscope.verification;

import com.vulnscope.exception.ScanException;
import com.vulnscope.model.Evidence;
import com.vulnscope.model.EvidenceType;
import com.vulnscope.model.Finding;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.VerificationStatus;
import com.vulnscope.service.HttpService;
import com.vulnscope.util.OriginUtil;
import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Verifies potential Open Redirect findings using a controlled baseline vs. external canary comparison
 * without following redirects.
 */
public class OpenRedirectVerifier implements VulnerabilityVerifier {
    static final String VERIFY_CANARY_HOST = "vulnscope-verify.invalid";
    static final String VERIFY_CANARY_URL = "https://" + VERIFY_CANARY_HOST + "/redirect-check";
    private final HttpService httpService;

    public OpenRedirectVerifier(HttpService httpService) {
        this.httpService = httpService;
    }

    @Override public String getName() { return "Open Redirect Verifier"; }

    @Override
    public boolean supports(Finding finding, ScanContext context) {
        return httpService != null && finding != null
                && "VULNSCOPE-REDIRECT-001".equals(finding.getDefinitionId())
                && finding.getParameter() != null && !finding.getParameter().isBlank();
    }

    @Override
    public VerificationResult verify(Finding finding, ScanContext context) {
        URI endpoint = ProbeUriBuilder.parseEndpointUri(finding);
        if (endpoint == null) return VerificationResult.inconclusive("Invalid endpoint URI for Open Redirect verification.");
        URI baselineUri = ProbeUriBuilder.withQueryParam(endpoint, finding.getParameter(), "/vulnscope-baseline");
        URI canaryUri = ProbeUriBuilder.withQueryParam(endpoint, finding.getParameter(), VERIFY_CANARY_URL);
        if (baselineUri == null || canaryUri == null) {
            return VerificationResult.inconclusive("Unable to construct verification URIs.");
        }

        try {
            HttpResponseData baseline = ProbeUriBuilder.executeGet(httpService, baselineUri, context, false, Map.of());
            HttpResponseData canary = ProbeUriBuilder.executeGet(httpService, canaryUri, context, false, Map.of());

            int canaryStatus = canary.getStatusCode();
            String canaryLocation = canary.firstHeader("Location").trim();
            if (canaryStatus < 300 || canaryStatus >= 400 || canaryLocation.isBlank()) {
                return VerificationResult.of(VerificationStatus.NOT_REPRODUCIBLE, 35,
                        List.of(new Evidence(EvidenceType.STATUS_CODE, endpoint.getPath(),
                                "Verification returned HTTP " + canaryStatus,
                                "Canary probe did not produce a 3xx redirect with a Location header.")),
                        "Open redirect indication was not reproduced during controlled verification.");
            }

            URI resolvedCanary = resolveLocation(canaryUri, canaryLocation);
            boolean externalCanary = resolvedCanary != null
                    && VERIFY_CANARY_HOST.equalsIgnoreCase(resolvedCanary.getHost())
                    && !Objects.equals(OriginUtil.normalizeOrigin(endpoint), OriginUtil.normalizeOrigin(resolvedCanary));

            String baselineLocation = baseline.firstHeader("Location").trim();
            URI resolvedBaseline = baselineLocation.isBlank() ? null : resolveLocation(baselineUri, baselineLocation);
            boolean baselineAlsoExternal = resolvedBaseline != null && VERIFY_CANARY_HOST.equalsIgnoreCase(resolvedBaseline.getHost());

            if (externalCanary && !baselineAlsoExternal) {
                return VerificationResult.of(VerificationStatus.VERIFIED, 92,
                        List.of(
                                new Evidence(EvidenceType.STATUS_CODE, endpoint.getPath(),
                                        "Baseline HTTP " + baseline.getStatusCode() + " vs Canary HTTP " + canaryStatus,
                                        "Controlled verification confirmed external-origin redirect without following it."),
                                new Evidence(EvidenceType.HEADER, endpoint.getPath(),
                                        "Location: " + resolvedCanary,
                                        "Target redirected parameter '" + finding.getParameter() + "' to controlled external canary host.")),
                        "Verified external-origin 3xx redirect using controlled baseline and canary probes (redirect not followed).");
            }

            return VerificationResult.of(VerificationStatus.NOT_REPRODUCIBLE, 40,
                    List.of(new Evidence(EvidenceType.HEADER, endpoint.getPath(),
                            "Location: " + canaryLocation,
                            "Redirect remained same-origin or did not resolve to the external canary host.")),
                    "Redirect target stayed within origin or failed external-origin verification.");
        } catch (ScanException ex) {
            return VerificationResult.inconclusive("Open Redirect verification stopped safely: " + ex.getMessage());
        }
    }

    private URI resolveLocation(URI base, String location) {
        try { return base.resolve(location).normalize(); }
        catch (IllegalArgumentException ex) { return null; }
    }
}
