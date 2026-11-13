package com.vulnscope.scanner;

import com.vulnscope.exception.ScanException;
import com.vulnscope.injection.ParameterTargetExtractor;
import com.vulnscope.injection.ProbeExecutor;
import com.vulnscope.model.Endpoint;
import com.vulnscope.model.EndpointSource;
import com.vulnscope.model.Evidence;
import com.vulnscope.model.EvidenceType;
import com.vulnscope.model.Finding;
import com.vulnscope.model.FindingStatus;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ModuleCategory;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.Severity;
import com.vulnscope.model.VerificationStatus;
import com.vulnscope.model.VulnerabilityCategory;
import com.vulnscope.service.HttpService;
import com.vulnscope.util.EvidenceSanitizer;
import com.vulnscope.util.OriginUtil;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CancellationException;

/**
 * Safely probes discovered GET redirect-like query parameters with a controlled external canary
 * URL without following redirects, checking for 3xx Location headers pointing off-origin.
 */
public class OpenRedirectIndicatorScanner implements ScannerModule {
    static final String CANARY_HOST = "untrusted.example";
    static final String CANARY_URL = "https://" + CANARY_HOST + "/vulnscope-redirect-check";
    private static final int MAX_PROBES = 8;
    private static final Set<String> REDIRECT_PARAMS = Set.of(
            "to", "url", "next", "redirect", "redirect_uri", "redirect_url",
            "return", "returnurl", "return_to", "dest", "destination", "target", "continue"
    );
    private final HttpService httpService;

    public OpenRedirectIndicatorScanner(HttpService httpService) {
        this.httpService = httpService;
    }

    @Override public String getName() { return "Open Redirect Indicator"; }
    @Override public ModuleCategory getCategory() { return ModuleCategory.SAFE_ACTIVE; }

    @Override
    public String skipReason(ScanContext context) {
        if (httpService == null) return "HTTP service unavailable";
        if (context != null && "true".equals(context.getMetadata().get("offlineDemo"))) return "Offline demo scan";
        if (context == null || context.getEndpoints() == null
                || context.getEndpoints().stream().noneMatch(this::hasRedirectCandidateParam)) {
            return "No server-side GET endpoints with redirect-like query parameters discovered";
        }
        return null;
    }

    @Override
    public List<Finding> scan(ScanContext context) {
        if (Thread.currentThread().isInterrupted()) throw new CancellationException("The scan was cancelled.");
        List<Finding> findings = new ArrayList<>();
        ScanPolicy base = context.getPolicy() == null ? ScanPolicy.safeDefaults() : context.getPolicy();
        int probed = 0;

        for (Endpoint endpoint : context.getEndpoints()) {
            if (Thread.currentThread().isInterrupted()) throw new CancellationException("The scan was cancelled.");
            if (probed >= MAX_PROBES || !context.hasRemainingRequestBudget()) break;
            if (!hasRedirectCandidateParam(endpoint)) continue;

            for (String param : endpoint.getParameters()) {
                if (!isRedirectParam(param)) continue;
                if (probed >= MAX_PROBES || !context.hasRemainingRequestBudget()) break;
                URI probeUri = ParameterTargetExtractor.withQueryParam(endpoint.getUri(), param, CANARY_URL);
                if (probeUri == null) continue;
                probed++;

                try {
                    HttpResponseData response = ProbeExecutor.executeGetNoFollow(httpService, probeUri, context, base);
                    int status = response.getStatusCode();
                    String location = response.firstHeader("Location").trim();
                    if (status < 300 || status >= 400 || location.isBlank()) continue;

                    URI resolved = resolveLocation(probeUri, location);
                    if (resolved == null || !CANARY_HOST.equalsIgnoreCase(resolved.getHost())) continue;

                    Finding finding = new Finding();
                    finding.setId(UUID.randomUUID().toString());
                    finding.setDefinitionId("VULNSCOPE-REDIRECT-001");
                    finding.setTitle("Potential Open Redirect");
                    finding.setCategory(VulnerabilityCategory.SECURITY_MISCONFIGURATION);
                    finding.setSeverity(Severity.MEDIUM);
                    finding.setCvss(4.7);
                    finding.setConfidence(85);
                    finding.setTarget(context.getTarget() == null ? "" : context.getTarget().getUrl());
                    finding.setEndpoint(endpoint.getUri().toString());
                    finding.setHttpMethod("GET");
                    finding.setParameter(param);
                    finding.setScanId(context.getScanId());
                    finding.setOrigin(OriginUtil.normalizeOrigin(endpoint.getUri()));
                    finding.setStatus(FindingStatus.POTENTIAL);
                    finding.setVerificationStatus(VerificationStatus.DETECTED);
                    finding.setCwe(List.of("CWE-601"));
                    finding.setEvidence(List.of(
                            new Evidence(EvidenceType.STATUS_CODE, endpoint.getUri().getPath(),
                                    "HTTP " + status, "Server returned a 3xx redirect response."),
                            new Evidence(EvidenceType.HEADER, endpoint.getUri().getPath(),
                                    "Location: " + EvidenceSanitizer.mask(location),
                                    "Location header directed to external untrusted canary host (" + CANARY_HOST + ").")));
                    finding.setDescription("Query parameter '" + param + "' on " + endpoint.getUri().getPath()
                            + " caused the server to return HTTP " + status + " redirecting to the untrusted external host "
                            + CANARY_HOST + ". Manual review is required to verify allowlist enforcement.");
                    finding.setRecommendation("Validate redirect targets by parsing the URL and matching exact scheme and hostname against an explicit allowlist.");
                    findings.add(finding);
                } catch (ScanException ex) {
                    if (Thread.currentThread().isInterrupted()) throw new CancellationException("The scan was cancelled.");
                    if (!context.hasRemainingRequestBudget()) break;
                }
            }
        }
        return findings;
    }

    private boolean hasRedirectCandidateParam(Endpoint endpoint) {
        if (endpoint == null || endpoint.getSource() == EndpointSource.SPA_ROUTE
                || !"GET".equalsIgnoreCase(endpoint.getMethod())
                || endpoint.getUri() == null || endpoint.getParameters() == null) return false;
        return endpoint.getParameters().stream().anyMatch(this::isRedirectParam);
    }

    private boolean isRedirectParam(String name) {
        return name != null && REDIRECT_PARAMS.contains(name.trim().toLowerCase(Locale.ROOT));
    }

    private URI resolveLocation(URI base, String location) {
        try { return base.resolve(location).normalize(); }
        catch (IllegalArgumentException ex) { return null; }
    }
}
