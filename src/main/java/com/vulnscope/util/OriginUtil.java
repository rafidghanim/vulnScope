package com.vulnscope.util;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;

/**
 * Canonicalizes HTTP(S) origins and constructs endpoint identities.
 * Default ports are removed; scheme, non-default port, normalized path, and method remain
 * significant.
 */
public final class OriginUtil {
    private OriginUtil() { }
    /** Returns a lowercase scheme/host origin with no path, query, fragment, or default port. */
    public static URI normalizeOrigin(URI uri) {
        if (uri == null || uri.getScheme() == null || uri.getHost() == null) return null;
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) return null;
        int port = uri.getPort();
        if ((scheme.equals("https") && port == 443) || (scheme.equals("http") && port == 80)) port = -1;
        try { return new URI(scheme, null, uri.getHost().toLowerCase(Locale.ROOT), port, null, null, null); }
        catch (URISyntaxException ex) { return null; }
    }
    public static String normalizedPath(URI uri) {
        if (uri == null || uri.getPath() == null || uri.getPath().isBlank()) return "/";
        String path = uri.normalize().getPath();
        return path.isBlank() ? "/" : path;
    }
    /** Returns {@code origin|path|METHOD}, plus hash-route path when fragment starts with {@code /}. */
    public static String endpointIdentity(URI uri, String method) {
        URI origin = normalizeOrigin(uri);
        String base = (origin == null ? "" : origin.toString()) + "|" + normalizedPath(uri) + "|"
                + (method == null ? "GET" : method.toUpperCase(Locale.ROOT));
        if (uri != null && uri.getFragment() != null && uri.getFragment().startsWith("/")) {
            String frag = uri.getFragment();
            int q = frag.indexOf('?');
            return base + "#" + (q >= 0 ? frag.substring(0, q) : frag);
        }
        return base;
    }
}
