package com.vulnscope.util;

import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

/** Resolves safe HTTP(S) references, removes fragments, and compares effective origins. */
public final class UrlNormalizer {
    private UrlNormalizer() { }

    /** Resolves a reference and rejects non-HTTP schemes, user info, and malformed URLs. */
    public static URI resolve(URI base, String reference) {
        if (base == null || reference == null || reference.isBlank()) return null;
        try {
            URI resolved = base.resolve(reference.trim()).normalize();
            if (!isHttp(resolved) || resolved.getHost() == null || resolved.getUserInfo() != null) return null;
            return new URI(resolved.getScheme().toLowerCase(Locale.ROOT), null,
                    resolved.getHost().toLowerCase(Locale.ROOT), normalizedPort(resolved),
                    emptyPath(resolved.getPath()), resolved.getQuery(), null);
        } catch (IllegalArgumentException | URISyntaxException ex) {
            return null;
        }
    }

    /** Extracts decoded query parameter names while discarding their values. */
    public static Set<String> queryParameters(URI uri) {
        Set<String> parameters = new LinkedHashSet<>();
        if (uri == null || uri.getRawQuery() == null) return parameters;
        for (String pair : uri.getRawQuery().split("&")) {
            String name = pair.split("=", 2)[0];
            if (!name.isBlank()) parameters.add(URLDecoder.decode(name, StandardCharsets.UTF_8));
        }
        return parameters;
    }

    /** Compares scheme, effective port, and host, optionally accepting descendants of the root host. */
    public static boolean sameOrigin(URI root, URI candidate, boolean allowSubdomains) {
        if (root == null || candidate == null || root.getHost() == null || candidate.getHost() == null) return false;
        if (!root.getScheme().equalsIgnoreCase(candidate.getScheme()) || effectivePort(root) != effectivePort(candidate)) return false;
        String rootHost = root.getHost().toLowerCase(Locale.ROOT);
        String candidateHost = candidate.getHost().toLowerCase(Locale.ROOT);
        return rootHost.equals(candidateHost) || (allowSubdomains && candidateHost.endsWith("." + rootHost));
    }

    private static int normalizedPort(URI uri) {
        int port = uri.getPort();
        if (("https".equalsIgnoreCase(uri.getScheme()) && port == 443) || ("http".equalsIgnoreCase(uri.getScheme()) && port == 80)) return -1;
        return port;
    }
    private static int effectivePort(URI uri) { return uri.getPort() >= 0 ? uri.getPort() : "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80; }
    private static String emptyPath(String path) { return path == null || path.isBlank() ? "/" : path; }
    private static boolean isHttp(URI uri) { return "http".equalsIgnoreCase(uri.getScheme()) || "https".equalsIgnoreCase(uri.getScheme()); }
}
