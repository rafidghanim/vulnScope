package com.vulnscope.auth;

import com.vulnscope.model.AuthState;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.util.OriginUtil;
import java.net.URI;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import org.jsoup.Jsoup;

/**
 * Validates that an authenticated {@link AuthSession} remains active across responses without
 * falling back to anonymous state or triggering unbounded credential re-submission.
 */
public class SessionValidator {
    private static final List<String> EXPIRATION_MARKERS = List.of(
            "session expired", "session has expired", "your session timed out",
            "please log in again", "please sign in again", "login required");

    /** Checks whether {@code response} indicates that the authenticated session expired or was invalidated. */
    public ValidationOutcome check(HttpResponseData response, AuthSession session, URI loginUri) {
        if (session == null || !session.isActive() || session.isEmpty()) {
            return ValidationOutcome.expired("Authenticated session has no active session cookies.");
        }
        if (response == null) {
            return ValidationOutcome.valid();
        }
        if (response.getStatusCode() == 401) {
            session.setActive(false);
            return ValidationOutcome.expired("Server returned HTTP 401 Unauthorized.");
        }
        if (loginUri != null) {
            String loginPath = OriginUtil.normalizedPath(loginUri);
            if (response.getStatusCode() >= 300 && response.getStatusCode() < 400) {
                String loc = response.firstHeader("Location");
                if (!loc.isBlank()) {
                    URI resolved = response.getUrl() != null ? response.getUrl().resolve(loc) : URI.create(loc);
                    if (loginPath.equals(OriginUtil.normalizedPath(resolved))) {
                        session.setActive(false);
                        return ValidationOutcome.expired("Server redirected to login page (" + loginPath + ").");
                    }
                }
            }
            if (response.getUrl() != null && loginPath.equals(OriginUtil.normalizedPath(response.getUrl()))) {
                String body = response.getBody() == null ? "" : response.getBody();
                if (!Jsoup.parse(body).select("form input[type=password]").isEmpty()) {
                    session.setActive(false);
                    return ValidationOutcome.expired("Response landed back on login form (" + loginPath + ").");
                }
            }
        }
        String body = response.getBody() == null ? "" : response.getBody().toLowerCase(Locale.ROOT);
        boolean hasExpMarker = EXPIRATION_MARKERS.stream().anyMatch(body::contains);
        if (hasExpMarker && (response.getStatusCode() == 403 || !Jsoup.parse(body).select("form input[type=password]").isEmpty())) {
            session.setActive(false);
            return ValidationOutcome.expired("Response indicated session expiration.");
        }
        if (session.activeCookieNames(Instant.now()).isEmpty()) {
            session.setActive(false);
            return ValidationOutcome.expired("Session cookies were invalidated or cleared by the server.");
        }
        return ValidationOutcome.valid();
    }

    public record ValidationOutcome(AuthState state, boolean expired, String reason) {
        public static ValidationOutcome valid() {
            return new ValidationOutcome(AuthState.AUTHENTICATED, false, null);
        }

        public static ValidationOutcome expired(String reason) {
            return new ValidationOutcome(AuthState.SESSION_EXPIRED, true, reason);
        }
    }
}
