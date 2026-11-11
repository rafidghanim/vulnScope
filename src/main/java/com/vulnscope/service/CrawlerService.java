package com.vulnscope.service;

import com.vulnscope.auth.SessionValidator;
import com.vulnscope.exception.ScanException;
import com.vulnscope.model.AccessContext;
import com.vulnscope.model.Endpoint;
import com.vulnscope.model.EndpointAuthClassification;
import com.vulnscope.model.EndpointSource;
import com.vulnscope.model.HtmlAnalysisResult;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.ScanPhase;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.util.UrlNormalizer;
import com.vulnscope.util.OriginUtil;
import java.net.URI;
import java.util.ArrayDeque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Queue;
import java.util.Set;
import java.util.function.BooleanSupplier;

/**
 * Performs bounded, rate-limited endpoint discovery plus a small fixed metadata probe set.
 *
 * <p>The crawler parses links, forms, scripts, stylesheets, robots, sitemaps, and naturally linked
 * source maps. It queues only supported in-scope GET resources, never submits forms, and records
 * endpoint observations through {@code EndpointQueryService}.</p>
 */
public class CrawlerService {
    private static final List<String> METADATA_PATHS = List.of("/robots.txt", "/sitemap.xml", "/security.txt", "/.well-known/security.txt");
    private final HttpService httpService;
    private final HtmlAnalysisService htmlAnalyzer;
    private final EndpointQueryService endpointQueryService = new EndpointQueryService();

    public CrawlerService(HttpService httpService, HtmlAnalysisService htmlAnalyzer) {
        this.httpService = httpService; this.htmlAnalyzer = htmlAnalyzer;
    }

    public record AuthenticatedCrawlOutcome(int requestCount, int pagesCrawled, boolean sessionExpired,
                                            String expirationReason, List<String> untestedRoutes) { }

    /** Adds collected responses, endpoints, forms, and counters to one in-progress scan context. */
    public CrawlResult crawl(ScanContext context, ScanObserver observer, BooleanSupplier cancelled) throws ScanException {
        AuthenticatedCrawlOutcome out = crawlInternal(context, observer, cancelled, null, null, null, true, List.of());
        return new CrawlResult(out.requestCount(), out.pagesCrawled());
    }

    /**
     * Performs authenticated crawling with session-expiration detection and untested-route tracking.
     */
    public AuthenticatedCrawlOutcome crawlAuthenticated(ScanContext context, ScanObserver observer,
                                                      BooleanSupplier cancelled, URI loginUri,
                                                      SessionValidator validator, URI protectedCheckUri) throws ScanException {
        return crawlAuthenticated(context, observer, cancelled, loginUri, validator, protectedCheckUri, List.of());
    }

    /**
     * Performs authenticated crawling from {@code context.primaryResponse()} plus additional
     * authenticated seed URIs (such as the target root or previously gated routes).
     */
    public AuthenticatedCrawlOutcome crawlAuthenticated(ScanContext context, ScanObserver observer,
                                                      BooleanSupplier cancelled, URI loginUri,
                                                      SessionValidator validator, URI protectedCheckUri,
                                                      List<URI> extraSeeds) throws ScanException {
        return crawlInternal(context, observer, cancelled, loginUri, validator, protectedCheckUri, false, extraSeeds);
    }

    private AuthenticatedCrawlOutcome crawlInternal(ScanContext context, ScanObserver observer,
                                                      BooleanSupplier cancelled, URI loginUri,
                                                      SessionValidator validator, URI protectedCheckUri,
                                                      boolean includeMetadataAndOptions,
                                                      List<URI> extraSeeds) throws ScanException {
        HttpResponseData initial = context.primaryResponse();
        if (initial == null) return new AuthenticatedCrawlOutcome(0, 0, false, null, List.of());
        ScanPolicy policy = context.getPolicy();
        URI root = initial.getUrl();
        AccessContext accessCtx = context.getAccessContext();
        ScanPhase phase = accessCtx == AccessContext.AUTHENTICATED
                ? ScanPhase.AUTHENTICATED_CRAWLING : ScanPhase.DISCOVERING_ENDPOINTS;

        Map<String, Endpoint> endpoints = new LinkedHashMap<>();
        Queue<Endpoint> queue = new ArrayDeque<>();
        Set<String> fetched = new LinkedHashSet<>();
        List<String> untestedRoutes = new java.util.ArrayList<>();
        boolean sessionExpired = false;
        String expirationReason = null;
        int pages = 1;

        Endpoint target = endpointFor(initial, 0, EndpointSource.TARGET, null, accessCtx);
        classifyFetchedEndpoint(target, initial, accessCtx, loginUri);
        endpointQueryService.merge(endpoints, target);
        fetched.add(fetchKey(root));
        discover(initial, 1, context, endpoints, queue, root, policy, accessCtx);
        if (extraSeeds != null) {
            String loginPath = loginUri == null ? null : OriginUtil.normalizedPath(loginUri);
            for (URI seed : extraSeeds) {
                if (seed == null || !inScope(root, seed, policy) || fetched.contains(fetchKey(seed))) continue;
                if (accessCtx == AccessContext.AUTHENTICATED && isLogoutPath(seed)) continue;
                if (loginPath != null && loginPath.equals(OriginUtil.normalizedPath(seed))) continue;
                Endpoint seedEndpoint = new Endpoint(seed, "GET", 1, EndpointSource.TARGET, root);
                seedEndpoint.setAccessContext(accessCtx);
                seedEndpoint.setAuthClassification(accessCtx == AccessContext.AUTHENTICATED
                        ? EndpointAuthClassification.AUTHENTICATED_DISCOVERED
                        : EndpointAuthClassification.UNVERIFIED);
                endpointQueryService.merge(endpoints, seedEndpoint);
                queue.add(seedEndpoint);
            }
        }

        if (includeMetadataAndOptions) {
            for (String path : METADATA_PATHS) {
                if (!context.hasRemainingRequestBudget()) break;
                ensureNotCancelled(cancelled);
                URI uri = UrlNormalizer.resolve(root, path);
                if (uri == null || fetched.contains(fetchKey(uri))) continue;
                delay(policy);
                HttpResponseData response;
                try {
                    response = httpService.execute(uri, "GET", context, Map.of());
                } catch (ScanException ex) {
                    ensureNotCancelled(cancelled);
                    continue;
                }
                fetched.add(fetchKey(uri));
                Endpoint endpoint = endpointFor(response, 1, EndpointSource.METADATA, root, accessCtx);
                classifyFetchedEndpoint(endpoint, response, accessCtx, loginUri);
                endpointQueryService.merge(endpoints, endpoint);
                if (response.getStatusCode() < 400) {
                    context.getResponses().add(response);
                    if (path.endsWith("robots.txt")) parseRobots(response, endpoints, root, policy, accessCtx);
                    if (path.endsWith("sitemap.xml")) parseSitemap(response, endpoints, queue, root, policy, accessCtx);
                }
                observer.onProgress(phase, 0.30, context.getOutboundRequestCount(), pages);
            }
        }

        String loginPath = loginUri == null ? null : OriginUtil.normalizedPath(loginUri);
        while (!queue.isEmpty() && pages < policy.getMaxPages() && context.hasRemainingRequestBudget()) {
            ensureNotCancelled(cancelled);
            Endpoint candidate = queue.remove();
            if (candidate.getDepth() > policy.getMaxDepth() || fetched.contains(fetchKey(candidate.getUri()))) continue;
            if (!inScope(root, candidate.getUri(), policy)) continue;
            if (accessCtx == AccessContext.AUTHENTICATED && isLogoutPath(candidate.getUri())) continue;
            if (accessCtx == AccessContext.AUTHENTICATED && loginPath != null
                    && loginPath.equals(OriginUtil.normalizedPath(candidate.getUri()))) continue;
            delay(policy);
            HttpResponseData response;
            try { response = httpService.execute(candidate.getUri(), "GET", context, Map.of()); }
            catch (ScanException ex) { ensureNotCancelled(cancelled); continue; }
            fetched.add(fetchKey(candidate.getUri()));
            candidate.setStatusCode(response.getStatusCode());
            candidate.setContentType(response.getContentType());
            candidate.setAccessContext(accessCtx);
            classifyFetchedEndpoint(candidate, response, accessCtx, loginUri);
            endpointQueryService.merge(endpoints, candidate);

            if (accessCtx == AccessContext.AUTHENTICATED && validator != null && context.getAuthSession() != null) {
                SessionValidator.ValidationOutcome check = checkSessionHealth(
                        response, context, validator, loginUri, protectedCheckUri);
                if (check.expired()) {
                    sessionExpired = true;
                    expirationReason = check.reason();
                    break;
                }
            }

            context.getResponses().add(response);
            if (isHtml(response)) {
                pages++;
                discover(response, candidate.getDepth() + 1, context, endpoints, queue, root, policy, accessCtx);
            } else if (isJavaScript(response)) {
                discoverSourceMap(response, candidate.getDepth() + 1, endpoints, queue, root, policy, accessCtx);
            } else if (isJson(response)) {
                parseOpenApi(response, endpoints, queue, root, policy, accessCtx);
            }
            observer.onProgress(phase, 0.30 + Math.min(0.20, pages / (double) policy.getMaxPages() * 0.20),
                    context.getOutboundRequestCount(), pages);
        }

        while (!queue.isEmpty()) {
            Endpoint rem = queue.remove();
            if (rem.getUri() != null && !fetched.contains(fetchKey(rem.getUri()))
                    && inScope(root, rem.getUri(), policy) && rem.getDepth() <= policy.getMaxDepth()) {
                untestedRoutes.add(rem.getUri().toString());
            }
        }

        if (includeMetadataAndOptions && context.hasRemainingRequestBudget()) {
            ensureNotCancelled(cancelled);
            delay(policy);
            try {
                HttpResponseData options = httpService.execute(root, "OPTIONS", context, Map.of());
                context.getResponses().add(options);
                Endpoint optionsEndpoint = endpointFor(options, 0, EndpointSource.METADATA, root, accessCtx);
                optionsEndpoint.setMethod("OPTIONS");
                classifyFetchedEndpoint(optionsEndpoint, options, accessCtx, loginUri);
                endpointQueryService.merge(endpoints, optionsEndpoint);
            } catch (ScanException ex) { ensureNotCancelled(cancelled); }
        }
        int totalRequests = context.getOutboundRequestCount();
        context.setEndpoints(List.copyOf(endpoints.values()));
        context.getMetadata().put("requestCount", String.valueOf(totalRequests));
        context.getMetadata().put("pagesCrawled", String.valueOf(pages));
        return new AuthenticatedCrawlOutcome(totalRequests, pages, sessionExpired, expirationReason, List.copyOf(untestedRoutes));
    }

    private SessionValidator.ValidationOutcome checkSessionHealth(HttpResponseData response, ScanContext context,
                                                                  SessionValidator validator, URI loginUri,
                                                                  URI protectedCheckUri) throws ScanException {
        if (response.getStatusCode() == 401 && protectedCheckUri != null && context.hasRemainingRequestBudget()) {
            // Single 401 may be endpoint-level authorization denial; verify protected session-check route before declaring global expiry.
            HttpResponseData sessionProbe = httpService.execute(protectedCheckUri, "GET", context, Map.of());
            return validator.check(sessionProbe, context.getAuthSession(), loginUri);
        }
        if (response.getStatusCode() == 401) {
            return SessionValidator.ValidationOutcome.valid();
        }
        return validator.check(response, context.getAuthSession(), loginUri);
    }

    private static boolean isLogoutPath(URI uri) {
        if (uri == null || uri.getPath() == null) return false;
        String path = uri.getPath().toLowerCase(Locale.ROOT);
        int slash = path.lastIndexOf('/');
        String lastSegment = slash >= 0 ? path.substring(slash + 1) : path;
        int dot = lastSegment.indexOf('.');
        String base = dot > 0 ? lastSegment.substring(0, dot) : lastSegment;
        return base.equals("logout") || base.equals("log-out") || base.equals("log_out")
                || base.equals("logoff") || base.equals("signout") || base.equals("sign-out")
                || base.equals("sign_out");
    }

    private void classifyFetchedEndpoint(Endpoint endpoint, HttpResponseData response, AccessContext accessCtx, URI loginUri) {
        if (endpoint == null || response == null) return;
        int status = response.getStatusCode();
        if (accessCtx == AccessContext.GUEST) {
            boolean redirectedToLogin = loginUri != null && response.getUrl() != null
                    && OriginUtil.normalizedPath(loginUri).equals(OriginUtil.normalizedPath(response.getUrl()))
                    && !OriginUtil.normalizedPath(loginUri).equals(OriginUtil.normalizedPath(endpoint.getUri()));
            if (status >= 200 && status < 300 && !redirectedToLogin) {
                endpoint.setAuthClassification(EndpointAuthClassification.PUBLIC);
            } else {
                endpoint.setAuthClassification(EndpointAuthClassification.UNVERIFIED);
            }
        } else if (status >= 200 && status < 300) {
            endpoint.setAuthClassification(EndpointAuthClassification.AUTHENTICATED_DISCOVERED);
        } else {
            endpoint.setAuthClassification(EndpointAuthClassification.UNVERIFIED);
        }
    }

    private void discover(HttpResponseData response, int depth, ScanContext context, Map<String, Endpoint> endpoints,
                          Queue<Endpoint> queue, URI root, ScanPolicy policy, AccessContext accessCtx) {
        if (!isHtml(response)) return;
        HtmlAnalysisResult analysis = htmlAnalyzer.analyze(response, depth);
        if (context.getMetadata().get("pageTitle") == null && analysis.getTitle() != null) context.getMetadata().put("pageTitle", analysis.getTitle());
        context.getForms().addAll(analysis.getForms());
        if (!analysis.getComments().isEmpty()) context.getMetadata().put("htmlComments", String.join("\n", analysis.getComments()));
        for (Endpoint endpoint : analysis.getEndpoints()) {
            if (!inScope(root, endpoint.getUri(), policy)) continue;
            endpoint.setAccessContext(accessCtx);
            endpoint.setAuthClassification(accessCtx == AccessContext.AUTHENTICATED
                    ? EndpointAuthClassification.AUTHENTICATED_DISCOVERED
                    : EndpointAuthClassification.UNVERIFIED);
            endpointQueryService.merge(endpoints, endpoint);
            if ((endpoint.getSource() == EndpointSource.LINK || endpoint.getSource() == EndpointSource.SITEMAP
                    || endpoint.getSource() == EndpointSource.SCRIPT || endpoint.getSource() == EndpointSource.SOURCE_MAP)
                    && "GET".equals(endpoint.getMethod())) queue.add(endpoint);
        }
    }

    private void parseRobots(HttpResponseData response, Map<String, Endpoint> endpoints, URI root, ScanPolicy policy, AccessContext accessCtx) {
        for (String line : response.getBody().split("\\R")) {
            String trimmed = line.trim();
            if (!trimmed.toLowerCase(Locale.ROOT).startsWith("disallow:") && !trimmed.toLowerCase(Locale.ROOT).startsWith("allow:")) continue;
            URI uri = UrlNormalizer.resolve(root, trimmed.substring(trimmed.indexOf(':') + 1).trim());
            if (uri != null && inScope(root, uri, policy)) {
                Endpoint ep = new Endpoint(uri, "GET", 1, EndpointSource.ROBOTS, response.getUrl());
                ep.setAccessContext(accessCtx);
                endpointQueryService.merge(endpoints, ep);
            }
        }
    }

    private void parseSitemap(HttpResponseData response, Map<String, Endpoint> endpoints, Queue<Endpoint> queue, URI root, ScanPolicy policy, AccessContext accessCtx) {
        java.util.regex.Matcher matcher = java.util.regex.Pattern.compile("(?is)<loc>\\s*([^<]+)\\s*</loc>").matcher(response.getBody());
        while (matcher.find()) {
            URI uri = UrlNormalizer.resolve(root, matcher.group(1));
            if (uri == null || !inScope(root, uri, policy)) continue;
            Endpoint endpoint = new Endpoint(uri, "GET", 1, EndpointSource.SITEMAP, response.getUrl());
            endpoint.setAccessContext(accessCtx);
            endpointQueryService.merge(endpoints, endpoint);
            queue.add(endpoint);
        }
    }

    private void discoverSourceMap(HttpResponseData response, int depth, Map<String, Endpoint> endpoints,
                                   Queue<Endpoint> queue, URI root, ScanPolicy policy, AccessContext accessCtx) {
        java.util.regex.Matcher matcher = java.util.regex.Pattern.compile("(?m)sourceMappingURL\\s*=\\s*([^\\s*]+)").matcher(response.getBody());
        while (matcher.find()) {
            URI uri = UrlNormalizer.resolve(response.getUrl(), matcher.group(1));
            if (uri == null || !inScope(root, uri, policy)) continue;
            Endpoint endpoint = new Endpoint(uri, "GET", depth, EndpointSource.SOURCE_MAP, response.getUrl());
            endpoint.setAccessContext(accessCtx);
            endpointQueryService.merge(endpoints, endpoint);
            queue.add(endpoint);
        }
    }

    private Endpoint endpointFor(HttpResponseData response, int depth, EndpointSource source, URI sourcePage, AccessContext accessCtx) {
        Endpoint endpoint = new Endpoint(response.getUrl(), response.getMethod(), depth, source, sourcePage);
        endpoint.setAccessContext(accessCtx);
        endpoint.setParameters(UrlNormalizer.queryParameters(response.getUrl()));
        endpoint.setStatusCode(response.getStatusCode());
        endpoint.setContentType(response.getContentType());
        return endpoint;
    }

    private boolean inScope(URI root, URI candidate, ScanPolicy policy) {
        return !policy.isSameOriginOnly() || UrlNormalizer.sameOrigin(root, candidate, policy.isAllowSubdomains());
    }
    private boolean isHtml(HttpResponseData response) { return response.getContentType() == null || response.getContentType().isBlank() || response.getContentType().toLowerCase(Locale.ROOT).contains("html"); }
    private boolean isJavaScript(HttpResponseData response) {
        String path = response.getUrl().getPath() == null ? "" : response.getUrl().getPath().toLowerCase(Locale.ROOT);
        String type = response.getContentType() == null ? "" : response.getContentType().toLowerCase(Locale.ROOT);
        return path.endsWith(".js") || type.contains("javascript");
    }

    private boolean isJson(HttpResponseData response) {
        String path = response.getUrl().getPath() == null ? "" : response.getUrl().getPath().toLowerCase(Locale.ROOT);
        String type = response.getContentType() == null ? "" : response.getContentType().toLowerCase(Locale.ROOT);
        return path.endsWith(".json") || type.contains("json");
    }

    private void parseOpenApi(HttpResponseData response, Map<String, Endpoint> endpoints,
                              Queue<Endpoint> queue, URI root, ScanPolicy policy, AccessContext accessCtx) {
        String body = response.getBody();
        if (body == null || body.isBlank() || (!body.contains("\"paths\"") && !body.contains("\"openapi\"") && !body.contains("\"swagger\""))) {
            return;
        }
        try {
            com.google.gson.JsonElement parsed = com.google.gson.JsonParser.parseString(body);
            if (!parsed.isJsonObject()) return;
            com.google.gson.JsonObject doc = parsed.getAsJsonObject();
            if (!doc.has("paths") || !doc.get("paths").isJsonObject()) return;
            int added = 0;
            for (var entry : doc.getAsJsonObject("paths").entrySet()) {
                if (added >= 25) break;
                String rawPath = entry.getKey();
                if (rawPath == null || rawPath.contains("{")) continue;
                URI uri = UrlNormalizer.resolve(root, rawPath);
                if (uri == null || !inScope(root, uri, policy)) continue;
                Set<String> queryParams = new LinkedHashSet<>();
                if (entry.getValue().isJsonObject()) {
                    var pathObj = entry.getValue().getAsJsonObject();
                    if (pathObj.has("get") && pathObj.get("get").isJsonObject()
                            && pathObj.get("get").getAsJsonObject().has("parameters")
                            && pathObj.get("get").getAsJsonObject().get("parameters").isJsonArray()) {
                        for (var p : pathObj.get("get").getAsJsonObject().getAsJsonArray("parameters")) {
                            if (p.isJsonObject()) {
                                var po = p.getAsJsonObject();
                                if (po.has("in") && "query".equalsIgnoreCase(po.get("in").getAsString())
                                        && po.has("name")) {
                                    queryParams.add(po.get("name").getAsString());
                                }
                            }
                        }
                    }
                }
                Endpoint ep = new Endpoint(uri, "GET", 1, EndpointSource.METADATA, response.getUrl());
                ep.setAccessContext(accessCtx);
                ep.setParameters(queryParams);
                endpointQueryService.merge(endpoints, ep);
                queue.add(ep);
                added++;
            }
        } catch (RuntimeException ignored) {
            // Ignore malformed JSON responses.
        }
    }
    private String fetchKey(URI uri) { return OriginUtil.endpointIdentity(uri, "GET"); }
    private void ensureNotCancelled(BooleanSupplier cancelled) throws ScanException { if (cancelled.getAsBoolean() || Thread.currentThread().isInterrupted()) throw new ScanException("The scan was cancelled."); }
    private void delay(ScanPolicy policy) throws ScanException {
        if (policy.getRequestDelayMillis() <= 0) return;
        try { Thread.sleep(policy.getRequestDelayMillis()); }
        catch (InterruptedException ex) { Thread.currentThread().interrupt(); throw new ScanException("The scan was cancelled.", ex); }
    }
}
