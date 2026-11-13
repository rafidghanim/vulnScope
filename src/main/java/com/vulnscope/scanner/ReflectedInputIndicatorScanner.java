package com.vulnscope.scanner;

import com.vulnscope.exception.ScanException;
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
import com.vulnscope.util.OriginUtil;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

/**
 * Safely probes discovered GET query parameters using a benign alphanumeric canary to identify
 * reflected input without sending HTML, JavaScript, or executable payloads.
 */
public class ReflectedInputIndicatorScanner implements ScannerModule {
    static final String BENIGN_CANARY = "vulnscopeProbe9182";
    private static final int MAX_PROBED_ENDPOINTS = 10;
    private final HttpService httpService;

    public ReflectedInputIndicatorScanner(HttpService httpService) {
        this.httpService = httpService;
    }

    @Override public String getName() { return "Reflected Input Indicator"; }
    @Override public ModuleCategory getCategory() { return ModuleCategory.SAFE_ACTIVE; }

    @Override
    public String skipReason(ScanContext context) {
        if (httpService == null) return "HTTP service unavailable";
        if (context != null && "true".equals(context.getMetadata().get("offlineDemo"))) return "Offline demo scan";
        if (context == null || context.getEndpoints() == null
                || context.getEndpoints().stream().noneMatch(e -> e.getSource() != EndpointSource.SPA_ROUTE
                        && "GET".equalsIgnoreCase(e.getMethod()) && !e.getParameters().isEmpty())) {
            return "No server-side GET endpoints with query parameters discovered";
        }
        return null;
    }

    @Override
    public List<Finding> scan(ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        ScanPolicy policy = context.getPolicy() == null ? ScanPolicy.safeDefaults() : context.getPolicy();
        int probed = 0;

        for (Endpoint endpoint : context.getEndpoints()) {
            if (probed >= MAX_PROBED_ENDPOINTS || !context.hasRemainingRequestBudget()) break;
            if (endpoint.getSource() == EndpointSource.SPA_ROUTE || !"GET".equalsIgnoreCase(endpoint.getMethod())
                    || endpoint.getParameters().isEmpty() || endpoint.getUri() == null) continue;
            for (String param : endpoint.getParameters()) {
                if (probed >= MAX_PROBED_ENDPOINTS || !context.hasRemainingRequestBudget()) break;
                URI probeUri = withCanary(endpoint.getUri(), param);
                if (probeUri == null) continue;
                probed++;
                try {
                    if (policy.getRequestDelayMillis() > 0) Thread.sleep(policy.getRequestDelayMillis());
                    HttpResponseData response = httpService.execute(probeUri, "GET", context, java.util.Map.of());
                    String body = response.getBody() == null ? "" : response.getBody();
                    if (!body.contains(BENIGN_CANARY)) continue;

                    String reflectionContext = classifyContext(body, response.getContentType());
                    String encodingNote = describeEncoding(response.getContentType(), reflectionContext);

                    Finding finding = new Finding();
                    finding.setId(UUID.randomUUID().toString());
                    finding.setDefinitionId("VULNSCOPE-REFLECT-001");
                    finding.setTitle("Reflected Input Detected");
                    finding.setCategory(VulnerabilityCategory.INFORMATION_DISCLOSURE);
                    finding.setSeverity(Severity.INFO);
                    finding.setCvss(0.0);
                    finding.setConfidence(75);
                    finding.setTarget(context.getTarget() == null ? "" : context.getTarget().getUrl());
                    finding.setEndpoint(endpoint.getUri().toString());
                    finding.setHttpMethod("GET");
                    finding.setParameter(param);
                    finding.setScanId(context.getScanId());
                    finding.setOrigin(OriginUtil.normalizeOrigin(endpoint.getUri()));
                    finding.setStatus(FindingStatus.INFORMATIONAL);
                    finding.setVerificationStatus(VerificationStatus.DETECTED);
                    finding.setReflectionContext(reflectionContext);
                    finding.setEncodingAnalysis(encodingNote);
                    finding.setBrowserValidationStatus("Not tested (server-side HTTP detection only)");
                    finding.setCwe(List.of("CWE-79"));
                    finding.setEvidence(List.of(new Evidence(EvidenceType.CONTENT_PATTERN, endpoint.getUri().getPath(),
                            "Parameter '" + param + "' reflected (" + reflectionContext + ")", encodingNote)));
                    finding.setDescription("A benign alphanumeric canary supplied in query parameter '" + param
                            + "' was reflected in the response (" + reflectionContext + "). " + encodingNote
                            + " Reflection alone does not confirm Cross-Site Scripting (XSS); manual verification of output encoding is required.");
                    finding.setRecommendation("Ensure all reflected user input is contextually encoded before rendering and enforce a strong Content-Security-Policy.");
                    findings.add(finding);
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                    return findings;
                } catch (ScanException ignored) {
                    // Ignore transient network errors on individual parameter probes.
                }
            }
        }
        return findings;
    }

    static String classifyContext(String body, String contentType) {
        String lowerType = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        if (lowerType.contains("json")) return "JSON response";
        if (!lowerType.isBlank() && !lowerType.contains("html")) return "Non-HTML (" + contentType + ")";
        int idx = body.indexOf(BENIGN_CANARY);
        String prefix = idx <= 0 ? "" : body.substring(Math.max(0, idx - 80), idx).toLowerCase(Locale.ROOT);
        if (prefix.contains("<script") && !prefix.contains("</script>")) return "Inline script block";
        int lastTagOpen = prefix.lastIndexOf('<');
        int lastTagClose = prefix.lastIndexOf('>');
        if (lastTagOpen > lastTagClose) return "HTML attribute/tag";
        return "HTML body";
    }

    static String describeEncoding(String contentType, String reflectionContext) {
        if (reflectionContext.startsWith("JSON") || reflectionContext.startsWith("Non-HTML")) {
            return "Reflected in non-HTML content (" + (contentType == null ? "unknown" : contentType) + "); HTML special-character encoding not applicable unless rendered unsafely by client scripts.";
        }
        return "Alphanumeric canary reflected verbatim in HTML; special-character encoding (<, >, \", ') was not probed because VulnScope does not send executable payloads.";
    }

    private URI withCanary(URI uri, String targetParam) {
        if (uri == null || targetParam == null || targetParam.isBlank()) return null;
        String query = uri.getRawQuery();
        StringBuilder updated = new StringBuilder();
        boolean replaced = false;
        if (query != null && !query.isBlank()) {
            for (String pair : query.split("&")) {
                if (!updated.isEmpty()) updated.append('&');
                int eq = pair.indexOf('=');
                String name = eq >= 0 ? pair.substring(0, eq) : pair;
                if (name.equals(targetParam)) {
                    updated.append(name).append('=').append(BENIGN_CANARY);
                    replaced = true;
                } else {
                    updated.append(pair);
                }
            }
        }
        if (!replaced) {
            if (!updated.isEmpty()) updated.append('&');
            updated.append(targetParam).append('=').append(BENIGN_CANARY);
        }
        try {
            String path = uri.getRawPath() == null ? "" : uri.getRawPath();
            return URI.create(uri.getScheme() + "://" + uri.getRawAuthority() + path + "?" + updated);
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }
}
