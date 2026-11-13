package com.vulnscope.scanner;

import com.vulnscope.exception.ScanException;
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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Inspects response headers for wildcard CORS configurations and safely probes for dynamic
 * Origin reflection using a benign untrusted Origin header without credentials.
 */
public class CorsSecurityScanner implements ScannerModule {
    static final String TEST_ORIGIN = "https://untrusted.example";
    private static final int MAX_ORIGIN_PROBES = 6;
    private final HttpService httpService;

    public CorsSecurityScanner() { this(null); }

    public CorsSecurityScanner(HttpService httpService) { this.httpService = httpService; }

    @Override public String getName() { return "CORS Configuration"; }
    @Override public ModuleCategory getCategory() { return ModuleCategory.CONFIGURATION; }

    @Override
    public List<Finding> scan(ScanContext context) {
        if (context == null || context.getResponses() == null) return List.of();
        List<Finding> reflectionFindings = new ArrayList<>();
        Set<String> reflectedEndpoints = new LinkedHashSet<>();

        if (httpService != null && !"true".equals(context.getMetadata().get("offlineDemo"))) {
            probeDynamicReflection(context, reflectedEndpoints, reflectionFindings);
        }

        List<Finding> findings = new ArrayList<>(reflectionFindings);
        Set<String> wildcardEndpoints = new LinkedHashSet<>();
        for (HttpResponseData response : context.getResponses()) {
            String acao = response.firstHeader("Access-Control-Allow-Origin");
            if (!"*".equals(acao.trim())) continue;
            String endpointKey = endpointKey(response.getUrl());
            if (reflectedEndpoints.contains(endpointKey) || !wildcardEndpoints.add(endpointKey)) continue;
            findings.add(buildWildcardFinding(context, response, acao));
        }
        return findings;
    }

    private void probeDynamicReflection(ScanContext context, Set<String> reflectedEndpoints, List<Finding> findings) {
        ScanPolicy policy = context.getPolicy() == null ? ScanPolicy.safeDefaults() : context.getPolicy();
        Set<String> probed = new LinkedHashSet<>();
        int probes = 0;

        List<HttpResponseData> prioritized = new ArrayList<>(context.getResponses());
        prioritized.sort((a, b) -> Boolean.compare(isApiOrJson(b), isApiOrJson(a)));

        for (HttpResponseData candidate : prioritized) {
            if (probes >= MAX_ORIGIN_PROBES || !context.hasRemainingRequestBudget()) break;
            if (candidate.getUrl() == null || !"GET".equalsIgnoreCase(candidate.getMethod())) continue;
            String key = endpointKey(candidate.getUrl());
            if (!probed.add(key)) continue;

            try {
                if (policy.getRequestDelayMillis() > 0) Thread.sleep(policy.getRequestDelayMillis());
                HttpResponseData response = httpService.execute(candidate.getUrl(), "GET", context, Map.of("Origin", TEST_ORIGIN));
                probes++;
                String reflected = response.firstHeader("Access-Control-Allow-Origin").trim();
                if (!TEST_ORIGIN.equalsIgnoreCase(reflected)) continue;

                reflectedEndpoints.add(key);
                boolean credentialsAllowed = "true".equalsIgnoreCase(response.firstHeader("Access-Control-Allow-Credentials").trim());
                findings.add(buildReflectionFinding(context, response, reflected, credentialsAllowed));
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                return;
            } catch (ScanException ex) {
                probes++;
                if (!context.hasRemainingRequestBudget()) break;
            }
        }
    }

    private Finding buildWildcardFinding(ScanContext context, HttpResponseData response, String acao) {
        boolean credentialsAllowed = "true".equalsIgnoreCase(response.firstHeader("Access-Control-Allow-Credentials").trim());
        boolean sensitivePath = isSensitivePath(response.getUrl() == null ? "" : response.getUrl().getPath());

        Finding finding = baseFinding(context, response, "VULNSCOPE-CORS-001");
        finding.setTitle(credentialsAllowed
                ? "Wildcard CORS Paired with Allow-Credentials (Browser-Rejected)"
                : "Wildcard CORS Policy (Access-Control-Allow-Origin: *)");
        finding.setSeverity(sensitivePath ? Severity.MEDIUM : Severity.LOW);
        finding.setCvss(credentialsAllowed ? 3.1 : 2.6);
        finding.setConfidence(95);
        finding.setStatus(FindingStatus.INFORMATIONAL);
        finding.setVerificationStatus(VerificationStatus.DETECTED);

        List<Evidence> evidence = new ArrayList<>();
        evidence.add(new Evidence(EvidenceType.HEADER, response.getMethod() + " response",
                "Access-Control-Allow-Origin: " + EvidenceSanitizer.mask(acao),
                "Wildcard origin permits any cross-origin site to read unauthenticated responses."));
        if (credentialsAllowed) {
            evidence.add(new Evidence(EvidenceType.HEADER, response.getMethod() + " response",
                    "Access-Control-Allow-Credentials: true",
                    "Server advertises credentials=true alongside wildcard origin; browsers block '*' with credentials, but this pattern warrants policy review."));
        }
        finding.setEvidence(evidence);
        finding.setDescription(credentialsAllowed
                ? "The endpoint responds with Access-Control-Allow-Origin: * and Access-Control-Allow-Credentials: true. Modern browsers reject wildcard origins with credentials, but this combination often indicates a misconfigured CORS policy."
                : "The endpoint responds with Access-Control-Allow-Origin: *, allowing any external web origin to read unauthenticated responses. For public resources this may be intentional.");
        finding.setRecommendation("Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins and avoid combining broad origins with Access-Control-Allow-Credentials: true.");
        return finding;
    }

    private Finding buildReflectionFinding(ScanContext context, HttpResponseData response, String reflected, boolean credentialsAllowed) {
        Finding finding = baseFinding(context, response, "VULNSCOPE-CORS-002");
        finding.setTitle(credentialsAllowed
                ? "Dynamic CORS Origin Reflection with Allow-Credentials"
                : "Dynamic CORS Origin Reflection (Without Credentials)");
        finding.setSeverity(credentialsAllowed ? Severity.MEDIUM : Severity.LOW);
        finding.setCvss(credentialsAllowed ? 6.5 : 3.1);
        finding.setConfidence(credentialsAllowed ? 90 : 85);
        finding.setStatus(credentialsAllowed ? FindingStatus.POTENTIAL : FindingStatus.INFORMATIONAL);
        finding.setVerificationStatus(VerificationStatus.VERIFIED);
        finding.setVerificationNotes(credentialsAllowed
                ? "Verified arbitrary Origin reflection with Access-Control-Allow-Credentials: true; response data sensitivity requires manual review."
                : "Verified arbitrary Origin reflection without credentials.");

        List<Evidence> evidence = new ArrayList<>();
        evidence.add(new Evidence(EvidenceType.HEADER, "GET probe with Origin: " + TEST_ORIGIN,
                "Access-Control-Allow-Origin: " + EvidenceSanitizer.mask(reflected),
                "Server reflected the untrusted test Origin header verbatim."));
        if (credentialsAllowed) {
            evidence.add(new Evidence(EvidenceType.HEADER, "GET probe response",
                    "Access-Control-Allow-Credentials: true",
                    "Credentials are permitted alongside dynamic Origin reflection; if authenticated endpoints rely on cookies or ambient credentials, third-party origins may read responses."));
        } else {
            evidence.add(new Evidence(EvidenceType.HEADER, "GET probe response",
                    "Access-Control-Allow-Credentials: <not true>",
                    "Credentials are not allowed; cross-origin reads are limited to unauthenticated content."));
        }
        finding.setEvidence(evidence);
        finding.setDescription(credentialsAllowed
                ? "Sending an untrusted Origin header (" + TEST_ORIGIN + ") caused the server to reflect it in Access-Control-Allow-Origin while also setting Access-Control-Allow-Credentials: true. Manual review is required to confirm whether sensitive authenticated endpoints are exposed."
                : "The server reflected an untrusted Origin header (" + TEST_ORIGIN + ") in Access-Control-Allow-Origin without Access-Control-Allow-Credentials: true. Without credentials, this is not directly exploitable for authenticated data theft.");
        finding.setRecommendation("Validate the Origin header against an explicit server-side allowlist rather than reflecting arbitrary request origins.");
        return finding;
    }

    private Finding baseFinding(ScanContext context, HttpResponseData response, String definitionId) {
        Finding finding = new Finding();
        finding.setId(UUID.randomUUID().toString());
        finding.setDefinitionId(definitionId);
        finding.setCategory(VulnerabilityCategory.HEADER);
        finding.setTarget(context.getTarget() == null ? "" : context.getTarget().getUrl());
        finding.setEndpoint(response.getUrl() == null ? "" : response.getUrl().toString());
        finding.setScanId(context.getScanId());
        if (response.getUrl() != null) finding.setOrigin(OriginUtil.normalizeOrigin(response.getUrl()));
        finding.setCwe(List.of("CWE-942"));
        return finding;
    }

    private String endpointKey(URI uri) { return uri == null ? "" : OriginUtil.endpointIdentity(uri, "GET"); }

    private boolean isApiOrJson(HttpResponseData response) {
        if (response == null || response.getUrl() == null) return false;
        String type = response.getContentType() == null ? "" : response.getContentType().toLowerCase(Locale.ROOT);
        return type.contains("json") || isSensitivePath(response.getUrl().getPath());
    }

    private boolean isSensitivePath(String path) {
        String lower = path == null ? "" : path.toLowerCase(Locale.ROOT);
        return lower.contains("/api") || lower.contains("/rest") || lower.contains("/auth")
                || lower.contains("/user") || lower.contains("/account") || lower.contains("/admin");
    }

    private static int parseInt(String value, int fallback) { try { return value == null ? fallback : Integer.parseInt(value); } catch (NumberFormatException ex) { return fallback; } }
}
