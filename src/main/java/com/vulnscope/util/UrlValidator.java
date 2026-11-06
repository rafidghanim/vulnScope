package com.vulnscope.util;

import com.vulnscope.exception.InvalidTargetException;
import java.net.URI;
import java.net.URISyntaxException;

/** Validates user-entered HTTP(S) target URLs and rejects embedded credentials. */
public final class UrlValidator {
    private UrlValidator() { }

    /** Returns a parsed HTTP(S) URI or throws a readable validation failure. */
    public static URI validate(String input) throws InvalidTargetException {
        if (input == null || input.isBlank()) throw new InvalidTargetException("Enter a target URL.");
        try {
            URI uri = new URI(input.trim());
            if (!"http".equalsIgnoreCase(uri.getScheme()) && !"https".equalsIgnoreCase(uri.getScheme())) {
                throw new InvalidTargetException("Only http:// and https:// targets are supported.");
            }
            if (uri.getHost() == null || uri.getHost().isBlank()) {
                throw new InvalidTargetException("Enter a complete URL with a valid host.");
            }
            if (uri.getUserInfo() != null) throw new InvalidTargetException("URLs containing embedded credentials are not supported.");
            return uri;
        } catch (URISyntaxException ex) {
            throw new InvalidTargetException("The target URL is malformed.");
        }
    }
}
