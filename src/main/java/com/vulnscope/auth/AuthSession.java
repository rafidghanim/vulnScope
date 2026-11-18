package com.vulnscope.auth;

import com.vulnscope.model.ScanPolicy;
import com.vulnscope.util.OriginUtil;
import java.net.URI;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Isolated in-memory authenticated session cookie jar enforcing RFC 6265 domain, path,
 * expiration, {@code Secure}, and scan-scope isolation rules.
 *
 * <p>Never leaks cookies to out-of-scope origins and never exposes raw cookie values via
 * {@link #toString()} or diagnostic accessors.</p>
 */
public class AuthSession {
    private static final List<DateTimeFormatter> EXPIRES_FORMATS = List.of(
            DateTimeFormatter.RFC_1123_DATE_TIME,
            DateTimeFormatter.ofPattern("EEE, dd-MMM-yyyy HH:mm:ss z", Locale.US),
            DateTimeFormatter.ofPattern("EEE, dd MMM yyyy HH:mm:ss z", Locale.US));

    private final URI sessionOrigin;
    private final String profileId;
    private final Map<CookieKey, StoredCookie> cookies = new LinkedHashMap<>();
    private final AtomicLong sequence = new AtomicLong(0);
    private volatile boolean active;

    public AuthSession(URI sessionOrigin, String profileId) {
        this.sessionOrigin = OriginUtil.normalizeOrigin(sessionOrigin);
        this.profileId = profileId;
    }

    public URI getSessionOrigin() { return sessionOrigin; }
    public String getProfileId() { return profileId; }
    public boolean isActive() { return active; }
    public void setActive(boolean active) { this.active = active; }

    /** Parses and stores valid {@code Set-Cookie} headers from {@code sourceUri}. */
    public synchronized void ingestSetCookies(URI sourceUri, List<String> setCookieHeaders, Instant now) {
        if (sourceUri == null || sourceUri.getHost() == null || setCookieHeaders == null || setCookieHeaders.isEmpty()) {
            return;
        }
        Instant current = now == null ? Instant.now() : now;
        String sourceHost = sourceUri.getHost().toLowerCase(Locale.ROOT);
        for (String header : setCookieHeaders) {
            if (header == null || header.isBlank()) continue;
            parseAndStore(sourceUri, sourceHost, header, current);
        }
    }

    /** Returns a formatted {@code Cookie} header if {@code targetUri} is in scope and has matching cookies. */
    public synchronized Optional<String> cookieHeaderFor(URI targetUri, ScanPolicy policy, Instant now) {
        if (targetUri == null || targetUri.getHost() == null || targetUri.getScheme() == null) {
            return Optional.empty();
        }
        if (!isInSessionScope(targetUri, policy)) {
            return Optional.empty();
        }
        Instant current = now == null ? Instant.now() : now;
        String targetHost = targetUri.getHost().toLowerCase(Locale.ROOT);
        String targetPath = OriginUtil.normalizedPath(targetUri);
        boolean isHttps = "https".equalsIgnoreCase(targetUri.getScheme());

        List<StoredCookie> matching = new ArrayList<>();
        var it = cookies.entrySet().iterator();
        while (it.hasNext()) {
            StoredCookie cookie = it.next().getValue();
            if (cookie.isExpired(current)) {
                it.remove();
                continue;
            }
            if (cookie.secure && !isHttps) continue;
            if (!domainMatches(targetHost, cookie.domain, cookie.hostOnly)) continue;
            if (!pathMatches(targetPath, cookie.path)) continue;
            matching.add(cookie);
        }
        if (matching.isEmpty()) return Optional.empty();

        matching.sort(Comparator.comparingInt((StoredCookie c) -> c.path.length()).reversed()
                .thenComparingLong(c -> c.createdSeq));
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < matching.size(); i++) {
            if (i > 0) sb.append("; ");
            sb.append(matching.get(i).name).append('=').append(matching.get(i).value);
        }
        return Optional.of(sb.toString());
    }

    /** Returns active cookie names only (never values) for safe diagnostics. */
    public synchronized List<String> activeCookieNames(Instant now) {
        Instant current = now == null ? Instant.now() : now;
        List<String> names = new ArrayList<>();
        cookies.values().removeIf(c -> c.isExpired(current));
        for (StoredCookie c : cookies.values()) {
            names.add(c.name);
        }
        return List.copyOf(names);
    }

    public synchronized int size() { return cookies.size(); }
    public synchronized boolean isEmpty() { return cookies.isEmpty(); }

    /** Clears all stored cookies and marks the session inactive. */
    public synchronized void clear() {
        cookies.clear();
        active = false;
    }

    private boolean isInSessionScope(URI targetUri, ScanPolicy policy) {
        URI targetOrigin = OriginUtil.normalizeOrigin(targetUri);
        if (targetOrigin == null) return false;
        if (sessionOrigin == null) return true;
        boolean sameOriginOnly = policy == null || policy.isSameOriginOnly();
        if (!sameOriginOnly) return true;
        if (!sessionOrigin.getScheme().equals(targetOrigin.getScheme())) return false;
        if (sessionOrigin.getPort() != targetOrigin.getPort()) return false;
        String baseHost = sessionOrigin.getHost();
        String targetHost = targetOrigin.getHost();
        if (baseHost.equals(targetHost)) return true;
        return policy != null && policy.isAllowSubdomains() && targetHost.endsWith("." + baseHost);
    }

    private void parseAndStore(URI sourceUri, String sourceHost, String header, Instant now) {
        String[] parts = header.split(";");
        if (parts.length == 0) return;
        String nameValue = parts[0].trim();
        int eq = nameValue.indexOf('=');
        if (eq <= 0) return;
        String name = nameValue.substring(0, eq).trim();
        String value = nameValue.substring(eq + 1).trim();
        if (name.isEmpty()) return;

        String domain = sourceHost;
        boolean hostOnly = true;
        String path = defaultPath(sourceUri.getPath());
        Instant expiresAt = null;
        Long maxAgeSeconds = null;
        boolean secure = false;
        boolean httpOnly = false;

        for (int i = 1; i < parts.length; i++) {
            String attr = parts[i].trim();
            if (attr.isEmpty()) continue;
            int attrEq = attr.indexOf('=');
            String attrName = (attrEq >= 0 ? attr.substring(0, attrEq) : attr).trim().toLowerCase(Locale.ROOT);
            String attrVal = attrEq >= 0 ? attr.substring(attrEq + 1).trim() : "";
            switch (attrName) {
                case "domain" -> {
                    String normalized = attrVal.startsWith(".") ? attrVal.substring(1) : attrVal;
                    normalized = normalized.toLowerCase(Locale.ROOT);
                    if (normalized.isEmpty() || normalized.startsWith(".") || normalized.endsWith(".")
                            || normalized.contains("..") || normalized.chars().anyMatch(Character::isWhitespace)) {
                        return; // Reject malformed Domain attribute
                    }
                    if (!normalized.contains(".") && !isIpAddress(normalized) && !sourceHost.equals(normalized)) {
                        return; // Reject single-label public-suffix Domain cookies
                    }
                    domain = normalized;
                    hostOnly = false;
                }
                case "path" -> {
                    if (attrVal.startsWith("/")) path = attrVal;
                }
                case "max-age" -> {
                    try { maxAgeSeconds = Long.parseLong(attrVal); }
                    catch (NumberFormatException ignored) { }
                }
                case "expires" -> {
                    Instant parsed = parseExpires(attrVal);
                    if (parsed != null) expiresAt = parsed;
                }
                case "secure" -> secure = true;
                case "httponly" -> httpOnly = true;
                default -> { }
            }
        }

        if (!hostOnly && !domainMatches(sourceHost, domain, false)) {
            return; // Reject cross-domain cookie injection
        }
        if (maxAgeSeconds != null) {
            expiresAt = maxAgeSeconds <= 0 ? now.minusSeconds(1) : now.plusSeconds(maxAgeSeconds);
        }

        CookieKey key = new CookieKey(domain, path, name);
        if (expiresAt != null && !expiresAt.isAfter(now)) {
            cookies.remove(key);
            return;
        }
        cookies.put(key, new StoredCookie(name, value, domain, hostOnly, path, expiresAt, secure, httpOnly,
                sequence.incrementAndGet()));
    }

    private static boolean domainMatches(String host, String cookieDomain, boolean hostOnly) {
        if (hostOnly || isIpAddress(cookieDomain) || isIpAddress(host)) {
            return host.equals(cookieDomain);
        }
        return host.equals(cookieDomain) || host.endsWith("." + cookieDomain);
    }

    private static boolean isIpAddress(String host) {
        if (host == null || host.isEmpty()) return false;
        String bare = host.startsWith("[") && host.endsWith("]") ? host.substring(1, host.length() - 1) : host;
        if (bare.indexOf(':') >= 0) return true; // IPv6 literal
        String[] parts = bare.split("\\.", -1);
        if (parts.length != 4) return false;
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) return false;
            for (int i = 0; i < part.length(); i++) {
                if (!Character.isDigit(part.charAt(i))) return false;
            }
            int octet = Integer.parseInt(part);
            if (octet < 0 || octet > 255) return false;
        }
        return true;
    }

    private static boolean pathMatches(String requestPath, String cookiePath) {
        if (requestPath.equals(cookiePath)) return true;
        if (!requestPath.startsWith(cookiePath)) return false;
        return cookiePath.endsWith("/") || requestPath.charAt(cookiePath.length()) == '/';
    }

    private static String defaultPath(String rawPath) {
        if (rawPath == null || rawPath.isEmpty() || !rawPath.startsWith("/")) return "/";
        int lastSlash = rawPath.lastIndexOf('/');
        return lastSlash <= 0 ? "/" : rawPath.substring(0, lastSlash);
    }

    private static Instant parseExpires(String raw) {
        if (raw == null || raw.isBlank()) return null;
        for (DateTimeFormatter fmt : EXPIRES_FORMATS) {
            try { return ZonedDateTime.parse(raw, fmt).toInstant(); }
            catch (DateTimeParseException ignored) { }
        }
        return null;
    }

    @Override
    public String toString() {
        return "AuthSession{origin=" + sessionOrigin + ", profileId='" + profileId + "', active=" + active
                + ", cookieCount=" + cookies.size() + "}";
    }

    private record CookieKey(String domain, String path, String name) { }

    private record StoredCookie(String name, String value, String domain, boolean hostOnly, String path,
                                Instant expiresAt, boolean secure, boolean httpOnly, long createdSeq) {
        boolean isExpired(Instant now) {
            return expiresAt != null && !expiresAt.isAfter(now);
        }
    }
}
