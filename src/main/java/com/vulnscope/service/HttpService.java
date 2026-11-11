package com.vulnscope.service;

import com.vulnscope.auth.AuthSession;
import com.vulnscope.exception.IncompleteHttpResponseException;
import com.vulnscope.exception.ScanException;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.TlsMetadata;
import com.vulnscope.scanner.HttpScanData;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.ConnectException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.logging.Level;
import java.util.logging.Logger;
import javax.net.ssl.SSLException;

/**
 * Reusable bounded HTTP engine supporting only GET, HEAD, and OPTIONS.
 *
 * <p>The service owns connect/request timeouts, redirect validation, body-size limiting, user
 * agent configuration, response capture, and validated TLS metadata. It never crawls, interprets
 * content, bypasses certificate validation, or sends state-changing methods.</p>
 */
public class HttpService {
    private static final Logger LOGGER = Logger.getLogger(HttpService.class.getName());
    private static final Set<String> SAFE_METHODS = Set.of("GET", "HEAD", "OPTIONS");
    private final int requestTimeoutSeconds;
    private final int maximumRedirects;
    private final int maximumBodyBytes;
    private final String userAgent;
    private final HttpClient client;

    public HttpService() { this(5, 10, 5, 2_000_000, "VulnScope/1.0 Educational Defensive Scanner"); }

    public HttpService(int connectTimeoutSeconds, int requestTimeoutSeconds, int maximumRedirects,
                       int maximumBodyBytes, String userAgent) {
        this.requestTimeoutSeconds = requestTimeoutSeconds;
        this.maximumRedirects = maximumRedirects;
        this.maximumBodyBytes = maximumBodyBytes;
        this.userAgent = userAgent;
        this.client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(connectTimeoutSeconds))
                .followRedirects(HttpClient.Redirect.NEVER).build();
    }

    /** Executes an allowed method and follows only redirects permitted by the scan policy. */
    public HttpResponseData execute(URI uri, String method, ScanPolicy policy) throws ScanException {
        return execute(uri, method, policy, Map.of(), null);
    }

    /** Executes an allowed method with optional safe extra request headers (never credentials/cookies). */
    public HttpResponseData execute(URI uri, String method, ScanPolicy policy, Map<String, String> extraHeaders) throws ScanException {
        return execute(uri, method, policy, extraHeaders, null);
    }

    /** Executes an allowed method while enforcing {@code budgetContext}'s shared request budget per wire attempt. */
    public HttpResponseData execute(URI uri, String method, ScanContext budgetContext, Map<String, String> extraHeaders) throws ScanException {
        return execute(uri, method, budgetContext, extraHeaders, true);
    }

    /** Executes an allowed method with explicit redirect-following control while preserving {@code budgetContext} and session state. */
    public HttpResponseData execute(URI uri, String method, ScanContext budgetContext, Map<String, String> extraHeaders,
                                    boolean followRedirects) throws ScanException {
        ScanPolicy base = budgetContext != null && budgetContext.getPolicy() != null
                ? budgetContext.getPolicy()
                : ScanPolicy.safeDefaults();
        ScanPolicy effective = base;
        if (!followRedirects && base.isFollowRedirects()) {
            effective = new ScanPolicy();
            effective.setMaxPages(base.getMaxPages());
            effective.setMaxDepth(base.getMaxDepth());
            effective.setMaxRequests(base.getMaxRequests());
            effective.setRequestDelayMillis(base.getRequestDelayMillis());
            effective.setSameOriginOnly(base.isSameOriginOnly());
            effective.setAllowSubdomains(base.isAllowSubdomains());
            effective.setFollowRedirects(false);
            effective.setSafePostVerification(base.isSafePostVerification());
        }
        return execute(uri, method, effective, extraHeaders, budgetContext);
    }

    /**
     * Executes a bounded POST request strictly when {@code budgetContext.getVerificationConfig().isSafePostVerificationEnabled()}
     * is explicitly enabled. Does not enable POST globally.
     */
    public HttpResponseData executeSafePost(URI uri, String contentType, byte[] body, ScanContext budgetContext,
                                            Map<String, String> extraHeaders) throws ScanException {
        if (budgetContext == null || !budgetContext.getVerificationConfig().isSafePostVerificationEnabled()) {
            throw new ScanException("Safe POST verification is disabled by policy.");
        }
        if (uri == null || !isHttp(uri)) throw new ScanException("Unsupported URI for safe POST verification.");
        URI wireUri = stripFragment(uri);
        ScanPolicy policy = budgetContext.getPolicy() == null ? ScanPolicy.safeDefaults() : budgetContext.getPolicy();
        HttpRequest.Builder builder = baseRequestBuilder(wireUri, extraHeaders);
        attachSessionCookie(builder, wireUri, policy, budgetContext);
        if (contentType != null && !contentType.isBlank()) {
            builder.header("Content-Type", contentType);
        }
        builder.POST(body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofByteArray(body));
        HttpResponseData response = sendPrepared(builder, uri, "POST", budgetContext);
        ingestSessionCookies(uri, response, budgetContext);
        return response;
    }

    /**
     * Executes a single bounded form-authentication POST strictly to {@code allowedLoginUri} or a
     * validated in-scope form action, preserving cookies across in-scope redirects without relaxing
     * {@link #execute} method restrictions.
     */
    public HttpResponseData executeAuthPost(URI actionUri, URI allowedLoginUri, byte[] formBody,
                                            ScanContext budgetContext) throws ScanException {
        if (budgetContext == null) {
            throw new ScanException("Authentication POST requires an active ScanContext.");
        }
        if (actionUri == null || !isHttp(actionUri) || allowedLoginUri == null || !isHttp(allowedLoginUri)) {
            throw new ScanException("Unsupported URI for form authentication.");
        }
        ScanPolicy policy = budgetContext.getPolicy() == null ? ScanPolicy.safeDefaults() : budgetContext.getPolicy();
        if (policy.isSameOriginOnly() && !sameAllowedOrigin(allowedLoginUri, actionUri, policy.isAllowSubdomains())) {
            throw new ScanException("Authentication form action is outside the allowed origin.");
        }

        URI current = actionUri;
        String currentMethod = "POST";
        List<URI> redirects = new ArrayList<>();
        long totalStart = System.nanoTime();
        for (int redirect = 0; redirect <= maximumRedirects; redirect++) {
            URI wireUri = stripFragment(current);
            HttpRequest.Builder builder = baseRequestBuilder(wireUri, Map.of());
            attachSessionCookie(builder, wireUri, policy, budgetContext);
            if ("POST".equals(currentMethod)) {
                builder.header("Content-Type", "application/x-www-form-urlencoded");
                builder.POST(formBody == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofByteArray(formBody));
            } else {
                builder.GET();
            }
            HttpResponseData response = sendPrepared(builder, current, currentMethod, budgetContext);
            ingestSessionCookies(current, response, budgetContext);

            String location = response.firstHeader("Location");
            if (!policy.isFollowRedirects() || !isRedirect(response.getStatusCode()) || location.isBlank()) {
                response.setRedirectChain(redirects);
                response.setDurationMillis((System.nanoTime() - totalStart) / 1_000_000);
                return response;
            }
            URI next;
            try { next = current.resolve(location).normalize(); }
            catch (IllegalArgumentException ex) { throw new ScanException("The server returned a malformed redirect location.", ex); }
            if (!isHttp(next) || (policy.isSameOriginOnly() && !sameAllowedOrigin(allowedLoginUri, next, policy.isAllowSubdomains()))) {
                response.setRedirectChain(redirects);
                response.setDurationMillis((System.nanoTime() - totalStart) / 1_000_000);
                return response;
            }
            redirects.add(next);
            current = next;
            currentMethod = (response.getStatusCode() == 307 || response.getStatusCode() == 308) ? "POST" : "GET";
        }
        throw new ScanException("Authentication exceeded the maximum redirect limit of " + maximumRedirects + ".");
    }

    private HttpResponseData execute(URI uri, String method, ScanPolicy policy, Map<String, String> extraHeaders,
                                     ScanContext budgetContext) throws ScanException {
        String normalizedMethod = method == null ? "GET" : method.toUpperCase(Locale.ROOT);
        if (!SAFE_METHODS.contains(normalizedMethod)) throw new ScanException("VulnScope only permits GET, HEAD, and OPTIONS requests.");
        URI original = uri;
        URI current = uri;
        List<URI> redirects = new ArrayList<>();
        long totalStart = System.nanoTime();
        for (int redirect = 0; redirect <= maximumRedirects; redirect++) {
            HttpResponseData response = send(current, normalizedMethod, extraHeaders, budgetContext);
            String location = response.firstHeader("Location");
            if (!policy.isFollowRedirects() || !isRedirect(response.getStatusCode()) || location.isBlank()) {
                response.setRedirectChain(redirects);
                response.setDurationMillis((System.nanoTime() - totalStart) / 1_000_000);
                return response;
            }
            URI next;
            try { next = current.resolve(location).normalize(); }
            catch (IllegalArgumentException ex) { throw new ScanException("The server returned a malformed redirect location.", ex); }
            if (!isHttp(next) || (policy.isSameOriginOnly() && !sameAllowedOrigin(original, next, policy.isAllowSubdomains()))) {
                response.setRedirectChain(redirects);
                response.setDurationMillis((System.nanoTime() - totalStart) / 1_000_000);
                return response;
            }
            redirects.add(next);
            current = next;
        }
        throw new ScanException("The target exceeded the maximum redirect limit of " + maximumRedirects + ".");
    }

    /** Compatibility adapter retained for legacy detector tests. */
    public HttpScanData fetch(URI uri) throws ScanException {
        HttpResponseData response = execute(uri, "GET", ScanPolicy.safeDefaults());
        return new HttpScanData(response.getUrl(), response.getStatusCode(), response.getHeaders(), response.getBody());
    }

    private HttpResponseData send(URI uri, String method, Map<String, String> extraHeaders,
                                ScanContext budgetContext) throws ScanException {
        URI wireUri = stripFragment(uri);
        ScanPolicy policy = budgetContext != null && budgetContext.getPolicy() != null
                ? budgetContext.getPolicy() : ScanPolicy.safeDefaults();
        HttpRequest.Builder builder = baseRequestBuilder(wireUri, extraHeaders);
        attachSessionCookie(builder, wireUri, policy, budgetContext);
        if ("GET".equals(method)) builder.GET(); else builder.method(method, HttpRequest.BodyPublishers.noBody());
        HttpResponseData response = sendPrepared(builder, uri, method, budgetContext);
        ingestSessionCookies(uri, response, budgetContext);
        return response;
    }

    private void attachSessionCookie(HttpRequest.Builder builder, URI wireUri, ScanPolicy policy, ScanContext budgetContext) {
        if (budgetContext == null) return;
        AuthSession session = budgetContext.getAuthSession();
        if (session == null) return;
        session.cookieHeaderFor(wireUri, policy, java.time.Instant.now())
                .ifPresent(cookieHeader -> builder.header("Cookie", cookieHeader));
    }

    private void ingestSessionCookies(URI sourceUri, HttpResponseData response, ScanContext budgetContext) {
        if (budgetContext == null || response == null) return;
        AuthSession session = budgetContext.getAuthSession();
        if (session == null) return;
        session.ingestSetCookies(sourceUri, response.getCookies(), java.time.Instant.now());
    }

    private HttpRequest.Builder baseRequestBuilder(URI wireUri, Map<String, String> extraHeaders) {
        HttpRequest.Builder builder = HttpRequest.newBuilder(wireUri).timeout(Duration.ofSeconds(requestTimeoutSeconds))
                .version(preferredVersion(wireUri))
                .header("User-Agent", userAgent).header("Accept", "text/html,application/xhtml+xml,application/javascript,application/json,text/plain,application/xml;q=0.8,*/*;q=0.5");
        if (extraHeaders != null) {
            extraHeaders.forEach((key, value) -> {
                if (key != null && value != null && !key.equalsIgnoreCase("Cookie") && !key.equalsIgnoreCase("Authorization")) {
                    builder.header(key, value);
                }
            });
        }
        return builder;
    }

    private HttpResponseData sendPrepared(HttpRequest.Builder builder, URI uri, String method,
                                        ScanContext budgetContext) throws ScanException {
        LOGGER.info(() -> "HTTP " + method + " " + safeLogTarget(uri));
        for (int attempt = 1; attempt <= 2; attempt++) {
            if (budgetContext != null && !budgetContext.tryConsumeRequestBudget()) {
                throw new ScanException("Scan request budget exhausted.");
            }
            HttpResponse<java.io.InputStream> raw = null;
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            boolean truncated = false;
            try {
                raw = client.send(builder.build(), HttpResponse.BodyHandlers.ofInputStream());
                if (!"HEAD".equals(method)) {
                    byte[] chunk = new byte[8192];
                    try (var stream = raw.body()) {
                        while (true) {
                            if (Thread.currentThread().isInterrupted()) {
                                throw new InterruptedException("The scan was cancelled.");
                            }
                            int remaining = maximumBodyBytes - buffer.size();
                            if (remaining <= 0) {
                                int extra = stream.read();
                                if (extra != -1) truncated = true;
                                break;
                            }
                            int read = stream.read(chunk, 0, Math.min(chunk.length, remaining));
                            if (read == -1) break;
                            buffer.write(chunk, 0, read);
                        }
                    }
                } else {
                    try (var stream = raw.body()) {
                        // Ensure HEAD response stream is closed cleanly.
                    }
                }
                return buildResponseData(raw, method, buffer.toByteArray(), truncated, false);
            } catch (java.net.http.HttpTimeoutException ex) {
                throw new ScanException("The target did not respond before the request timed out.", ex);
            } catch (UnknownHostException ex) {
                throw new ScanException("The target host could not be found (DNS error).", ex);
            } catch (ConnectException ex) {
                throw new ScanException("Connection to the target was refused or unavailable.", ex);
            } catch (SSLException ex) {
                throw new ScanException("The target presented an invalid or unsupported TLS certificate.", ex);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw new ScanException("The scan was cancelled.", ex);
            } catch (IOException ex) {
                if (attempt == 1 && !Thread.currentThread().isInterrupted()) {
                    LOGGER.fine(() -> "Retrying HTTP " + method + " " + safeLogTarget(uri) + " after transient IO failure: " + ex.getMessage());
                    continue;
                }
                LOGGER.log(Level.WARNING, "HTTP " + method + " " + safeLogTarget(uri) + " failed ("
                        + ex.getClass().getSimpleName() + ": " + ex.getMessage() + ")", ex);
                if (raw != null && !"HEAD".equals(method) && buffer.size() > 0) {
                    HttpResponseData partial = buildResponseData(raw, method, buffer.toByteArray(), false, true);
                    throw new IncompleteHttpResponseException("The HTTP response could not be read safely.", ex, partial);
                }
                throw new ScanException("The HTTP response could not be read safely.", ex);
            } catch (IllegalArgumentException ex) {
                LOGGER.log(Level.WARNING, "HTTP " + method + " " + safeLogTarget(uri) + " failed ("
                        + ex.getClass().getSimpleName() + ": " + ex.getMessage() + ")", ex);
                throw new ScanException("The HTTP response could not be read safely.", ex);
            }
        }
        throw new ScanException("The HTTP response could not be read safely.");
    }

    private HttpResponseData buildResponseData(HttpResponse<java.io.InputStream> raw, String method, byte[] bytes,
                                             boolean truncated, boolean incomplete) {
        HttpResponseData result = new HttpResponseData();
        result.setUrl(raw.uri());
        result.setMethod(method);
        result.setStatusCode(raw.statusCode());
        result.setHeaders(raw.headers().map());
        result.setCookies(result.headerValues("Set-Cookie"));
        result.setBody(new String(bytes, StandardCharsets.UTF_8));
        result.setContentType(result.firstHeader("Content-Type"));
        result.setContentLength(parseLength(result.firstHeader("Content-Length"), bytes.length));
        result.setReceivedBytes(bytes.length);
        result.setTruncated(truncated);
        result.setIncomplete(incomplete);
        raw.sslSession().ifPresent(session -> result.setTlsMetadata(tlsMetadata(session)));
        return result;
    }

    static HttpClient.Version preferredVersion(URI uri) {
        return uri != null && "http".equalsIgnoreCase(uri.getScheme())
                ? HttpClient.Version.HTTP_1_1
                : HttpClient.Version.HTTP_2;
    }

    private URI stripFragment(URI uri) throws ScanException {
        if (uri == null || uri.getFragment() == null) return uri;
        try {
            return new URI(uri.getScheme(), uri.getAuthority(), uri.getPath(), uri.getQuery(), null);
        } catch (URISyntaxException ex) {
            throw new ScanException("The target URL is malformed.", ex);
        }
    }

    private TlsMetadata tlsMetadata(javax.net.ssl.SSLSession session) {
        TlsMetadata metadata = new TlsMetadata();
        metadata.setProtocol(session.getProtocol());
        try {
            if (session.getPeerCertificates().length > 0 && session.getPeerCertificates()[0] instanceof X509Certificate certificate) {
                metadata.setCertificateSubject(certificate.getSubjectX500Principal().getName());
                metadata.setIssuer(certificate.getIssuerX500Principal().getName());
                LocalDateTime from = LocalDateTime.ofInstant(certificate.getNotBefore().toInstant(), ZoneId.systemDefault());
                LocalDateTime until = LocalDateTime.ofInstant(certificate.getNotAfter().toInstant(), ZoneId.systemDefault());
                metadata.setValidFrom(from);
                metadata.setValidUntil(until);
                metadata.setDaysRemaining(ChronoUnit.DAYS.between(LocalDateTime.now(), until));
                metadata.setHostnameMatch(true);
            }
        } catch (javax.net.ssl.SSLPeerUnverifiedException ignored) {
            metadata.setHostnameMatch(false);
        }
        return metadata;
    }

    private boolean sameAllowedOrigin(URI original, URI candidate, boolean allowSubdomains) {
        if (!original.getScheme().equalsIgnoreCase(candidate.getScheme())) return false;
        if (effectivePort(original) != effectivePort(candidate)) return false;
        String root = original.getHost().toLowerCase(Locale.ROOT);
        String host = candidate.getHost() == null ? "" : candidate.getHost().toLowerCase(Locale.ROOT);
        return host.equals(root) || (allowSubdomains && host.endsWith("." + root));
    }

    private int effectivePort(URI uri) { return uri.getPort() >= 0 ? uri.getPort() : "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80; }
    private boolean isRedirect(int status) { return status >= 300 && status < 400; }
    private boolean isHttp(URI uri) { return "http".equalsIgnoreCase(uri.getScheme()) || "https".equalsIgnoreCase(uri.getScheme()); }
    private long parseLength(String value, long fallback) { try { return Long.parseLong(value); } catch (NumberFormatException ex) { return fallback; } }
    private String safeLogTarget(URI uri) { return uri.getScheme() + "://" + uri.getAuthority() + (uri.getPath().isBlank() ? "/" : uri.getPath()); }

    public int getRequestTimeoutSeconds() { return requestTimeoutSeconds; }
    public int getMaximumRedirects() { return maximumRedirects; }
    public int getMaximumBodyBytes() { return maximumBodyBytes; }
}
