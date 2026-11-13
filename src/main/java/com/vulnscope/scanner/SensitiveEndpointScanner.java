package com.vulnscope.scanner;

import com.vulnscope.exception.IncompleteHttpResponseException;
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
import com.vulnscope.model.VulnerabilityCategory;
import com.vulnscope.service.HttpService;
import com.vulnscope.util.EvidenceSanitizer;
import com.vulnscope.util.OriginUtil;
import com.vulnscope.util.UrlNormalizer;
import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CancellationException;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Pattern;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;

/**
 * Safely checks well-known sensitive endpoints and directory candidates, validating Content-Type
 * and body signatures against the primary root HTML to avoid Angular/SPA fallback false positives.
 */
public class SensitiveEndpointScanner implements ScannerModule {
    private static final Logger LOGGER = Logger.getLogger(SensitiveEndpointScanner.class.getName());
    private static final List<String> PROBE_PATHS = List.of(
            "/.env", "/metrics", "/swagger.json", "/openapi.json", "/api-docs",
            "/logs", "/access.log", "/error.log", "/package.json.bak", "/backup.sql",
            "/ftp", "/files", "/backup", "/uploads");
    private static final Pattern ACCESS_LOG_PATTERN = Pattern.compile(
            "(?m)\\b\\d{1,3}(?:\\.\\d{1,3}){3}\\b.*\"(?:GET|POST|PUT|DELETE|HEAD|OPTIONS)\\s+/");
    private static final Pattern DIRECTORY_INDEX_PATTERN = Pattern.compile(
            "(?is)(<title>\\s*Index of\\s*/[^<]*</title>|<h[12]>\\s*(?:Index of\\s*/|listing directory\\s+/)|<ul[^>]*id=[\"']files[\"'])");
    private static final Pattern DIRECTORY_STRUCTURE_PATTERN = Pattern.compile(
            "(?is)(Parent Directory|Last modified|href=[\"']\\.\\./[\"']|<pre>|<ul[^>]*id=[\"']files[\"']|<table[^>]*>)");
    private final HttpService httpService;

    public SensitiveEndpointScanner(HttpService httpService) {
        this.httpService = httpService;
    }

    @Override public String getName() { return "Sensitive Endpoint Exposure"; }
    @Override public ModuleCategory getCategory() { return ModuleCategory.SAFE_ACTIVE; }

    @Override
    public List<Finding> scan(ScanContext context) {
        if (context == null || context.primaryResponse() == null) return List.of();
        HttpResponseData primary = context.primaryResponse();
        URI root = primary.getUrl();
        if (root == null) return List.of();

        List<HttpResponseData> candidates = new ArrayList<>(context.getResponses());
        Set<String> seen = new LinkedHashSet<>();
        for (HttpResponseData r : candidates) {
            if (r.getUrl() != null) seen.add(OriginUtil.endpointIdentity(r.getUrl(), r.getMethod()));
        }

        if (httpService != null && !"true".equals(context.getMetadata().get("offlineDemo"))) {
            ScanPolicy policy = context.getPolicy() == null ? ScanPolicy.safeDefaults() : context.getPolicy();
            for (String path : PROBE_PATHS) {
                if (Thread.currentThread().isInterrupted()) throw new CancellationException("The scan was cancelled.");
                if (!context.hasRemainingRequestBudget()) break;
                URI probe = UrlNormalizer.resolve(root, path);
                if (probe == null || seen.contains(OriginUtil.endpointIdentity(probe, "GET"))) continue;
                try {
                    if (policy.getRequestDelayMillis() > 0) Thread.sleep(policy.getRequestDelayMillis());
                    HttpResponseData response = httpService.execute(probe, "GET", context, Map.of());
                    seen.add(OriginUtil.endpointIdentity(probe, "GET"));
                    candidates.add(response);
                    if (response.getStatusCode() < 400) {
                        context.getResponses().add(response);
                        Endpoint ep = new Endpoint(probe, "GET", 1, EndpointSource.METADATA, root);
                        ep.setStatusCode(response.getStatusCode());
                        ep.setContentType(response.getContentType());
                    }
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                    throw new CancellationException("The scan was cancelled.");
                } catch (ScanException ex) {
                    if (Thread.currentThread().isInterrupted()) throw new CancellationException("The scan was cancelled.");
                    LOGGER.log(Level.WARNING, "Sensitive endpoint probe failed for " + probe.getPath() + ": " + ex.getMessage());
                    if (ex instanceof IncompleteHttpResponseException incompleteEx) {
                        HttpResponseData partial = incompleteEx.getPartialResponse();
                        if (isDirectoryCandidate(partial)) {
                            seen.add(OriginUtil.endpointIdentity(probe, "GET"));
                            candidates.add(partial);
                        }
                    }
                    if (!context.hasRemainingRequestBudget()) break;
                }
            }
        }

        List<Finding> findings = new ArrayList<>();
        for (HttpResponseData response : candidates) {
            if (response.getStatusCode() != 200 || response.getUrl() == null) continue;
            if (OriginUtil.endpointIdentity(response.getUrl(), "GET").equals(OriginUtil.endpointIdentity(root, "GET"))) continue;
            if (isSpaFallback(response, primary)) continue;

            boolean isDirectoryListing = isStructuredDirectoryListing(response);
            String matchReason = isDirectoryListing
                    ? "Structured directory index listing detected"
                    : (response.isIncomplete() ? null : classifySensitiveContent(response));
            if (matchReason == null) continue;

            Finding finding = new Finding();
            finding.setId(UUID.randomUUID().toString());
            finding.setDefinitionId(isDirectoryListing ? "VULNSCOPE-DIR-001" : "VULNSCOPE-EXPOSED-001");
            finding.setTitle(isDirectoryListing
                    ? "Exposed Directory Listing"
                    : "Exposed Sensitive Endpoint (" + safePath(response.getUrl()) + ")");
            finding.setCategory(VulnerabilityCategory.INFORMATION_DISCLOSURE);
            finding.setSeverity(Severity.MEDIUM);
            finding.setCvss(5.3);
            finding.setTarget(context.getTarget() == null ? "" : context.getTarget().getUrl());
            finding.setEndpoint(response.getUrl().toString());
            finding.setScanId(context.getScanId());
            finding.setOrigin(OriginUtil.normalizeOrigin(response.getUrl()));
            finding.setStatus(FindingStatus.POTENTIAL);
            finding.setCwe(List.of(isDirectoryListing ? "CWE-548" : "CWE-200"));

            if (isDirectoryListing) {
                List<String> entries = extractDirectoryEntries(response.getBody(), response.getUrl());
                boolean incomplete = response.isIncomplete();
                int confidence = incomplete ? (entries.isEmpty() ? 45 : 65) : (entries.isEmpty() ? 62 : 88);
                finding.setConfidence(confidence);
                String entrySummary = entries.isEmpty() ? "Empty directory index" : "Entries: " + String.join(", ", entries);
                String snippet = EvidenceSanitizer.mask(firstNonBlankLine(response.getBody()));
                String transferNote = incomplete
                        ? "Incomplete HTTP 200 (" + response.getReceivedBytes() + " / "
                            + (response.getContentLength() > 0 ? response.getContentLength() : "unknown")
                            + " bytes received before EOF)"
                        : "HTTP " + response.getStatusCode() + " (" + response.getContentType() + ")";
                finding.setEvidence(List.of(new Evidence(EvidenceType.ENDPOINT, safePath(response.getUrl()),
                        transferNote + " • " + entrySummary, "Snippet: " + snippet)));
                finding.setDescription("The endpoint " + safePath(response.getUrl())
                        + (incomplete ? " returned an incomplete HTTP 200 response whose received bytes contain "
                                      : " returned HTTP 200 with ")
                        + "a structured directory listing rather than an application page or SPA fallback. "
                        + entrySummary + ".");
                finding.setRecommendation("Disable public directory indexing on static file servers and restrict access to internal directories.");
            } else {
                finding.setConfidence(85);
                String snippet = EvidenceSanitizer.mask(firstNonBlankLine(response.getBody()));
                finding.setEvidence(List.of(new Evidence(EvidenceType.ENDPOINT, safePath(response.getUrl()),
                        "HTTP " + response.getStatusCode() + " (" + response.getContentType() + ") • " + snippet, matchReason)));
                finding.setDescription("The endpoint returned HTTP 200 with non-SPA content matching a sensitive resource pattern (" + matchReason + ").");
                finding.setRecommendation("Restrict access to operational, configuration, or API documentation endpoints from unauthenticated clients.");
            }
            findings.add(finding);
        }
        return findings;
    }

    static boolean isDirectoryCandidate(HttpResponseData response) {
        if (response == null || response.getStatusCode() != 200 || response.getBody().isBlank()) return false;
        String type = lower(response.getContentType());
        return type.isBlank() || type.contains("html") || type.contains("text/plain");
    }

    static boolean isStructuredDirectoryListing(HttpResponseData response) {
        if (!isDirectoryCandidate(response)) return false;
        String body = response.getBody();
        return DIRECTORY_INDEX_PATTERN.matcher(body).find() && DIRECTORY_STRUCTURE_PATTERN.matcher(body).find();
    }

    static List<String> extractDirectoryEntries(String body, URI baseUri) {
        if (body == null || body.isBlank()) return List.of();
        Document doc = Jsoup.parse(body, baseUri == null ? "" : baseUri.toString());
        String baseHost = baseUri == null || baseUri.getHost() == null ? "" : baseUri.getHost().toLowerCase(Locale.ROOT);
        List<String> entries = new ArrayList<>();
        for (Element link : doc.select("a[href]")) {
            String href = link.attr("href").trim();
            String lowerHref = href.toLowerCase(Locale.ROOT);
            String text = link.text().trim();
            if (href.isEmpty() || href.startsWith("#") || href.startsWith("?")
                    || "../".equals(href) || "./".equals(href) || "/".equals(href) || "~".equals(text)
                    || lowerHref.startsWith("javascript:") || lowerHref.startsWith("mailto:")) continue;
            if (isExternalLink(href, baseHost)) continue;
            String label = text.isEmpty() ? href : text;
            if (!entries.contains(label)) entries.add(label);
            if (entries.size() >= 10) break;
        }
        return entries;
    }

    private static boolean isExternalLink(String href, String baseHost) {
        String lower = href.toLowerCase(Locale.ROOT);
        if (!lower.startsWith("http://") && !lower.startsWith("https://") && !lower.startsWith("//")) return false;
        try {
            URI parsed = URI.create(lower.startsWith("//") ? "http:" + href : href);
            String host = parsed.getHost() == null ? "" : parsed.getHost().toLowerCase(Locale.ROOT);
            return !host.isEmpty() && !host.equals(baseHost);
        } catch (IllegalArgumentException ex) {
            return true;
        }
    }

    static boolean isSpaFallback(HttpResponseData candidate, HttpResponseData primary) {
        String candidateType = lower(candidate.getContentType());
        String candidateBody = candidate.getBody() == null ? "" : candidate.getBody();
        if (!candidateType.contains("html") && !looksLikeHtml(candidateBody)) return false;
        String primaryBody = primary.getBody() == null ? "" : primary.getBody();
        if (!candidate.isIncomplete() && candidateBody.equals(primaryBody)) return true;
        String lowerBody = candidateBody.toLowerCase(Locale.ROOT);
        if (lowerBody.contains("<app-root") || lowerBody.contains("ng-version=")
                || (lowerBody.contains("<div id=\"root\"") && primaryBody.contains("id=\"root\""))
                || (lowerBody.contains("<div id=\"app\"") && primaryBody.contains("id=\"app\""))) {
            return true;
        }
        // When incomplete, conservatively reject partial HTML that looks like a truncated prefix of primary root HTML.
        return candidate.isIncomplete() && !candidateBody.isBlank() && primaryBody.startsWith(candidateBody);
    }

    private String classifySensitiveContent(HttpResponseData response) {
        String path = safePath(response.getUrl()).toLowerCase(Locale.ROOT);
        String type = lower(response.getContentType());
        String body = response.getBody() == null ? "" : response.getBody();
        if (body.isBlank() || looksLikeHtml(body)) return null;

        if (path.endsWith("/.env") && body.matches("(?is).*\\b[A-Z0-9_]{3,}=.+")) {
            return "Environment configuration key-value pairs detected";
        }
        if (path.endsWith("/metrics") && (body.contains("# HELP ") || body.contains("# TYPE "))) {
            return "Prometheus/operational metrics output detected";
        }
        if ((path.endsWith("/swagger.json") || path.endsWith("/openapi.json") || path.endsWith("/api-docs"))
                && type.contains("json") && (body.contains("\"openapi\"") || body.contains("\"swagger\"") || body.contains("\"paths\""))) {
            return "OpenAPI/Swagger specification exposed";
        }
        if ((path.endsWith("/access.log") || path.endsWith("/error.log") || path.endsWith("/logs"))
                && (ACCESS_LOG_PATTERN.matcher(body).find() || body.contains("[error]") || body.contains("HTTP/1."))) {
            return "Application/HTTP access log entries exposed";
        }
        if (path.endsWith(".bak") && (body.contains("\"dependencies\"") || (body.contains("\"name\"") && body.contains("\"version\"")))) {
            return "Backup configuration or package manifest exposed";
        }
        if (path.endsWith(".sql") && (body.contains("CREATE TABLE ") || body.contains("INSERT INTO ") || body.contains("SQLite") || body.contains("MySQL dump"))) {
            return "SQL database dump content exposed";
        }
        return null;
    }

    private static boolean looksLikeHtml(String body) {
        String trimmed = body.trim().toLowerCase(Locale.ROOT);
        return trimmed.startsWith("<!doctype html") || trimmed.startsWith("<html");
    }

    private static String firstNonBlankLine(String body) {
        if (body == null) return "";
        for (String line : body.split("\\R")) {
            if (!line.isBlank()) return line.trim().substring(0, Math.min(120, line.trim().length()));
        }
        return "";
    }

    private static String safePath(URI uri) { return uri.getPath() == null || uri.getPath().isBlank() ? "/" : uri.getPath(); }
    private static String lower(String value) { return value == null ? "" : value.toLowerCase(Locale.ROOT); }
}
