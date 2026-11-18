package com.vulnscope.auth;

import com.vulnscope.exception.ScanException;
import com.vulnscope.model.AccessContext;
import com.vulnscope.model.AuthMethod;
import com.vulnscope.model.AuthState;
import com.vulnscope.model.FormInfo;
import com.vulnscope.model.HtmlAnalysisResult;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.service.HtmlAnalysisService;
import com.vulnscope.service.HttpService;
import com.vulnscope.util.OriginUtil;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ThreadLocalRandom;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;

/**
 * Discovers and executes bounded HTML form authentication with conservative validation and
 * multi-signal MFA/OTP detection. Never brute-forces credentials or bypasses MFA.
 */
public class FormAuthenticator {
    private static final Set<String> CSRF_FIELD_HINTS = Set.of(
            "csrf", "csrf_token", "_csrf", "csrftoken", "_token", "authenticity_token", "__requestverificationtoken");
    private static final Set<String> STRONG_OTP_NAMES = Set.of(
            "otp", "totp", "mfa", "mfa_code", "2fa", "two_factor", "verification_code", "passcode", "auth_code");
    private static final Set<String> GENERIC_CODE_NAMES = Set.of("token", "code", "pin");
    private static final List<String> MFA_TEXT_MARKERS = List.of(
            "one-time password", "one time password", "authenticator app", "two-factor", "2-factor",
            "two factor", "2fa", "multi-factor", "mfa", "verification code", "enter the code", "otp");
    private static final List<String> FAILURE_TEXT_MARKERS = List.of(
            "invalid username", "invalid password", "incorrect password", "incorrect username",
            "authentication failed", "login failed", "bad credentials", "invalid credentials");
    private static final List<String> AUTH_LANDING_CUES = List.of(
            "logout", "log out", "sign out", "signout", "my account", "dashboard", "welcome");
    private static final List<String> CAPTCHA_MARKERS = List.of(
            "g-recaptcha", "h-captcha", "cf-turnstile", "recaptcha", "hcaptcha", "turnstile",
            "verify you are human");
    private static final String CAPTCHA_ELEMENT_SELECTOR =
            "div[class*=captcha], div[id*=captcha], span[class*=captcha], span[id*=captcha], "
                    + "iframe[src*=captcha], img[src*=captcha], img[alt*=captcha], "
                    + "input[name*=captcha], input[id*=captcha], label[for*=captcha]";
    private static final List<String> VERIFICATION_INTERVENTION_MARKERS = List.of(
            "verify your email", "confirm your email", "email verification", "check your inbox",
            "sms verification", "activate your account", "account activation", "verification link");
    private static final List<String> CSRF_RETRY_MARKERS = List.of(
            "csrf", "xsrf", "invalid token", "token mismatch", "expired token");

    private final HttpService httpService;
    private final HtmlAnalysisService htmlAnalysisService;

    public FormAuthenticator(HttpService httpService, HtmlAnalysisService htmlAnalysisService) {
        this.httpService = httpService;
        this.htmlAnalysisService = htmlAnalysisService;
    }

    public AuthAttemptResult authenticate(AuthConfig config, ScanContext rootContext) {
        return authenticate(config, rootContext, null);
    }

    /**
     * Authenticates using {@code config} against {@code rootContext}'s shared request budget.
     *
     * @param protectedProbeUri optional protected route previously observed to deny anonymous access;
     *                          preferred for proving {@link AuthState#AUTHENTICATED}.
     */
    public AuthAttemptResult authenticate(AuthConfig config, ScanContext rootContext, URI protectedProbeUri) {
        if (config == null || !config.isEnabled() || config.getMethod() == AuthMethod.NONE) {
            return AuthAttemptResult.of(AuthState.NOT_CONFIGURED, null, null, "Authentication is not configured.", null);
        }
        if (config.getMethod() != AuthMethod.HTML_FORM) {
            return AuthAttemptResult.of(AuthState.UNSUPPORTED, null, null, "Unsupported authentication method: " + config.getMethod(), null);
        }
        if (rootContext == null || httpService == null || htmlAnalysisService == null) {
            return AuthAttemptResult.of(AuthState.AUTH_FAILED, null, null, "Authentication dependencies unavailable.", null);
        }
        URI loginUri = parseHttpUri(config.getLoginUrl());
        if (loginUri == null) {
            return AuthAttemptResult.of(AuthState.AUTH_FAILED, null, null, "Invalid or non-HTTP(S) login URL.", null);
        }
        ScanPolicy policy = rootContext.getPolicy() == null ? ScanPolicy.safeDefaults() : rootContext.getPolicy();
        URI targetUri = rootContext.getTarget() != null ? parseHttpUri(rootContext.getTarget().getUrl()) : loginUri;
        if (policy.isSameOriginOnly() && targetUri != null && !sameOrigin(targetUri, loginUri, policy.isAllowSubdomains())) {
            return AuthAttemptResult.of(AuthState.AUTH_FAILED, null, null, "Login URL is outside scan scope.", null);
        }

        AuthSession session = new AuthSession(loginUri, config.getProfileId());
        ScanContext authContext = rootContext.createChildContext(AccessContext.AUTHENTICATED, session);

        try {
            checkCancelled();
            if (!authContext.hasRemainingRequestBudget()) {
                session.clear();
                return AuthAttemptResult.of(AuthState.AUTH_FAILED, null, null, "Request budget exhausted before login form discovery.", null);
            }

            // DISCOVERING_FORM
            HttpResponseData loginPage = httpService.execute(loginUri, "GET", authContext, Map.of());
            String loginBody = loginPage.getBody() == null ? "" : loginPage.getBody();

            String preMfa = detectMfaReason(loginBody, loginPage.getUrl());
            if (preMfa != null) {
                session.clear();
                return AuthAttemptResult.of(AuthState.MFA_REQUIRED, null, loginPage.getUrl(),
                        "MFA/OTP challenge detected on login page; manual user intervention is required.", preMfa);
            }
            String preIntervention = detectInterventionReason(loginBody, loginPage.getUrl());
            if (preIntervention != null) {
                session.clear();
                return AuthAttemptResult.of(AuthState.AUTHENTICATION_INTERVENTION_REQUIRED, null, loginPage.getUrl(),
                        preIntervention, preIntervention);
            }

            HtmlAnalysisResult analysis = htmlAnalysisService.analyze(loginPage, 0);
            FormInfo loginForm = selectLoginForm(analysis.getForms(), config, loginBody, loginPage.getUrl(), targetUri, policy);
            if (loginForm == null) {
                session.clear();
                if (looksLikeJsLogin(loginBody)) {
                    return AuthAttemptResult.of(AuthState.UNSUPPORTED, null, loginPage.getUrl(),
                            "No HTML login form found; page appears to use JavaScript-rendered authentication.", null);
                }
                return AuthAttemptResult.of(AuthState.AUTH_FAILED, null, loginPage.getUrl(),
                        "No HTML login form found on login page.", null);
            }

            if (loginForm.getEnctype().toLowerCase(Locale.ROOT).contains("multipart/form-data")) {
                session.clear();
                return AuthAttemptResult.of(AuthState.UNSUPPORTED, null, loginPage.getUrl(),
                        "Multipart login forms are unsupported.", null);
            }
            String method = loginForm.getMethod() == null ? "GET" : loginForm.getMethod().toUpperCase(Locale.ROOT);
            if (!"POST".equals(method) && !"GET".equals(method)) {
                session.clear();
                return AuthAttemptResult.of(AuthState.UNSUPPORTED, null, loginPage.getUrl(),
                        "Unsupported login form method: " + method, null);
            }

            String userField = resolveUsernameField(loginForm, config);
            String passField = resolvePasswordField(loginForm, config);
            if (userField == null || passField == null) {
                session.clear();
                return AuthAttemptResult.of(AuthState.AUTH_FAILED, null, loginPage.getUrl(),
                        "Unable to identify username or password input fields.", null);
            }

            checkCancelled();
            if (!authContext.hasRemainingRequestBudget()) {
                session.clear();
                return AuthAttemptResult.of(AuthState.AUTH_FAILED, null, loginPage.getUrl(),
                        "Request budget exhausted before credential submission.", null);
            }

            // AUTHENTICATING (single bounded submission, with at most 1 CSRF token refresh if 403 CSRF error)
            HttpResponseData submitResp = submitForm(loginForm, config, loginUri, userField, passField, method, authContext);
            String submitBody = submitResp.getBody() == null ? "" : submitResp.getBody();
            if ("POST".equals(method) && submitResp.getStatusCode() == 403 && looksLikeCsrfRejection(submitBody)
                    && authContext.hasRemainingRequestBudget()) {
                checkCancelled();
                HttpResponseData refreshed = httpService.execute(loginUri, "GET", authContext, Map.of());
                String refreshedBody = refreshed.getBody() == null ? "" : refreshed.getBody();
                FormInfo refreshedForm = selectLoginForm(
                        htmlAnalysisService.analyze(refreshed, 0).getForms(), config,
                        refreshedBody, refreshed.getUrl(), targetUri, policy);
                if (refreshedForm != null && authContext.hasRemainingRequestBudget()) {
                    String rfUser = resolveUsernameField(refreshedForm, config);
                    String rfPass = resolvePasswordField(refreshedForm, config);
                    if (rfUser != null && rfPass != null) {
                        submitResp = submitForm(refreshedForm, config, loginUri, rfUser, rfPass, method, authContext);
                        submitBody = submitResp.getBody() == null ? "" : submitResp.getBody();
                        loginForm = refreshedForm;
                    }
                }
            }

            String postMfa = detectMfaReason(submitBody, submitResp.getUrl());
            if (postMfa != null) {
                session.clear();
                return AuthAttemptResult.of(AuthState.MFA_REQUIRED, null, submitResp.getUrl(),
                        "MFA/OTP verification required after credential submission; automatic authentication stopped.", postMfa);
            }
            String postIntervention = detectInterventionReason(submitBody, submitResp.getUrl());
            if (postIntervention != null) {
                session.clear();
                return AuthAttemptResult.of(AuthState.AUTHENTICATION_INTERVENTION_REQUIRED, null, submitResp.getUrl(),
                        postIntervention, postIntervention);
            }

            if (isExplicitFailure(submitResp, submitBody, config)) {
                session.clear();
                return AuthAttemptResult.of(AuthState.AUTH_FAILED, null, submitResp.getUrl(),
                        "Authentication failed (explicit failure indicator or 401/403 response).", null);
            }

            if (validateAuthenticatedSession(config, authContext, loginUri, loginForm.getAction(), submitResp, submitBody, protectedProbeUri)) {
                session.setActive(true);
                return AuthAttemptResult.of(AuthState.AUTHENTICATED, session, submitResp.getUrl(),
                        "Authenticated session established and validated.", null);
            }

            session.clear();
            return AuthAttemptResult.of(AuthState.AUTH_FAILED, null, submitResp.getUrl(),
                    "Authentication response was ambiguous or lacked corroborating session proof (failed closed).", null);
        } catch (CancellationException ex) {
            session.clear();
            throw ex;
        } catch (ScanException ex) {
            session.clear();
            return AuthAttemptResult.of(AuthState.AUTH_FAILED, null, loginUri,
                    "Authentication request failed: " + ex.getMessage(), null);
        }
    }

    private boolean validateAuthenticatedSession(AuthConfig config, ScanContext authContext, URI loginUri, URI formAction,
                                                 HttpResponseData submitResp, String submitBody, URI protectedProbeUri)
            throws ScanException {
        if (submitResp.getStatusCode() >= 400) return false;
        String lowerBody = submitBody.toLowerCase(Locale.ROOT);
        if (containsPasswordForm(submitBody) && !matchesSuccessIndicator(config, submitResp, lowerBody)) {
            return false;
        }

        // 1. Preferred: verify against a known protected route that previously denied anonymous access
        if (protectedProbeUri != null && authContext.hasRemainingRequestBudget()) {
            HttpResponseData probe = httpService.execute(protectedProbeUri, "GET", authContext, Map.of());
            String probeBody = probe.getBody() == null ? "" : probe.getBody();
            if (probe.getStatusCode() >= 200 && probe.getStatusCode() < 300
                    && !isAtLoginPath(probe.getUrl(), loginUri, formAction)
                    && !containsPasswordForm(probeBody)
                    && !isExplicitFailure(probe, probeBody, config)) {
                return true;
            }
            return false;
        }

        // 2. Configured success indicator (URL substring or body text)
        if (config.getSuccessIndicator() != null && !config.getSuccessIndicator().isBlank()) {
            return matchesSuccessIndicator(config, submitResp, lowerBody);
        }

        // 3. Conservative fallback: redirect away from login to 2xx non-password-form page WITH authenticated landing cues
        boolean leftLogin = !isAtLoginPath(submitResp.getUrl(), loginUri, formAction);
        boolean hasAuthCue = AUTH_LANDING_CUES.stream().anyMatch(lowerBody::contains);
        return leftLogin && !containsPasswordForm(submitBody) && hasAuthCue;
    }

    static String detectMfaReason(String html, URI url) {
        if (html == null || html.isBlank()) return null;
        String path = url == null || url.getPath() == null ? "" : url.getPath().toLowerCase(Locale.ROOT);
        boolean mfaUrl = path.contains("/mfa") || path.contains("/2fa") || path.contains("/otp") || path.contains("/totp");

        Document doc = Jsoup.parse(html, url == null ? "" : url.toString());
        String pageText = doc.text().toLowerCase(Locale.ROOT);
        boolean hasTextSignal = MFA_TEXT_MARKERS.stream().anyMatch(pageText::contains);

        for (Element form : doc.select("form")) {
            boolean hasPassword = !form.select("input[type=password]").isEmpty();
            for (Element input : form.select("input[name], input[id]")) {
                String type = input.attr("type").toLowerCase(Locale.ROOT);
                if ("hidden".equals(type) || "submit".equals(type) || "button".equals(type)) continue;
                String name = input.attr("name").toLowerCase(Locale.ROOT);
                String id = input.attr("id").toLowerCase(Locale.ROOT);
                String placeholder = input.attr("placeholder").toLowerCase(Locale.ROOT);
                String labelText = findLabelText(doc, input.attr("id")).toLowerCase(Locale.ROOT);
                if (isCsrfName(name) || isCsrfName(id)) continue;

                boolean strongName = STRONG_OTP_NAMES.stream().anyMatch(k -> name.contains(k) || id.contains(k));
                boolean genericName = GENERIC_CODE_NAMES.contains(name) || GENERIC_CODE_NAMES.contains(id);
                boolean attrCue = MFA_TEXT_MARKERS.stream().anyMatch(m -> placeholder.contains(m) || labelText.contains(m));

                if (strongName && (hasTextSignal || attrCue || mfaUrl || !hasPassword)) {
                    return "Detected interactive MFA/OTP field '" + (!name.isEmpty() ? name : id) + "'.";
                }
                if (genericName && (attrCue || (hasTextSignal && !hasPassword) || mfaUrl)) {
                    return "Detected challenge field '" + (!name.isEmpty() ? name : id) + "' with MFA context.";
                }
            }
        }
        if (mfaUrl && hasTextSignal) {
            return "Redirected to MFA verification challenge URL (" + path + ").";
        }
        return null;
    }

    private static String findLabelText(Document doc, String id) {
        if (id == null || id.isBlank()) return "";
        Element label = doc.selectFirst("label[for=" + id + "]");
        return label == null ? "" : label.text();
    }

    private static boolean isCsrfName(String raw) {
        if (raw == null || raw.isBlank()) return false;
        return CSRF_FIELD_HINTS.stream().anyMatch(raw::contains);
    }

    static String detectInterventionReason(String html, URI url) {
        if (html == null || html.isBlank()) return null;
        String lowerHtml = html.toLowerCase(Locale.ROOT);
        for (String marker : CAPTCHA_MARKERS) {
            if (lowerHtml.contains(marker)) {
                return "CAPTCHA challenge detected (" + marker + "); manual user intervention is required.";
            }
        }
        org.jsoup.nodes.Document doc = Jsoup.parse(html, url == null ? "" : url.toString());
        if (doc.selectFirst(CAPTCHA_ELEMENT_SELECTOR) != null) {
            return "CAPTCHA challenge detected (captcha form element); manual user intervention is required.";
        }
        String text = doc.text().toLowerCase(Locale.ROOT);
        for (String marker : VERIFICATION_INTERVENTION_MARKERS) {
            if (text.contains(marker)) {
                return "Account or contact verification required (" + marker + "); manual user intervention is required.";
            }
        }
        return null;
    }

    private HttpResponseData submitForm(FormInfo form, AuthConfig config, URI loginUri,
                                        String userField, String passField, String method,
                                        ScanContext authContext) throws ScanException {
        Map<String, String> payload = buildFormPayload(form, config, userField, passField);
        if ("POST".equals(method)) {
            byte[] encodedBytes = urlEncode(payload).getBytes(StandardCharsets.UTF_8);
            return httpService.executeAuthPost(form.getAction(), loginUri, encodedBytes, authContext);
        }
        URI getSubmit = appendQuery(form.getAction(), urlEncode(payload));
        return httpService.execute(getSubmit, "GET", authContext, Map.of());
    }

    private static boolean looksLikeCsrfRejection(String body) {
        if (body == null || body.isBlank()) return false;
        String lower = body.toLowerCase(Locale.ROOT);
        return CSRF_RETRY_MARKERS.stream().anyMatch(lower::contains);
    }

    private FormInfo selectLoginForm(List<FormInfo> forms, AuthConfig config, String html,
                                     URI pageUrl, URI targetUri, ScanPolicy policy) {
        if (forms == null || forms.isEmpty()) return null;
        AuthDiscoveryService.DiscoveredAuthForm best = AuthDiscoveryService.selectBestLoginForm(
                forms, html, pageUrl, targetUri, policy);
        if (best != null && resolvePasswordField(best.form(), config) != null) {
            return best.form();
        }
        for (FormInfo form : forms) {
            if (resolvePasswordField(form, config) != null) return form;
        }
        if (config.getUsernameFieldOverride() != null && !config.getUsernameFieldOverride().isBlank()
                && config.getPasswordFieldOverride() != null && !config.getPasswordFieldOverride().isBlank()) {
            return forms.getFirst();
        }
        return null;
    }

    private String resolveUsernameField(FormInfo form, AuthConfig config) {
        if (config.getUsernameFieldOverride() != null && !config.getUsernameFieldOverride().isBlank()) {
            return config.getUsernameFieldOverride().trim();
        }
        for (Map.Entry<String, String> entry : form.getInputs().entrySet()) {
            String type = entry.getValue() == null ? "" : entry.getValue().toLowerCase(Locale.ROOT);
            String name = entry.getKey().toLowerCase(Locale.ROOT);
            if ("email".equals(type) || ("text".equals(type) || type.isBlank())
                    && (name.contains("user") || name.contains("email") || name.contains("login") || name.contains("account"))) {
                return entry.getKey();
            }
        }
        for (Map.Entry<String, String> entry : form.getInputs().entrySet()) {
            String type = entry.getValue() == null ? "" : entry.getValue().toLowerCase(Locale.ROOT);
            if ("text".equals(type) || "email".equals(type) || type.isBlank()) return entry.getKey();
        }
        return null;
    }

    private String resolvePasswordField(FormInfo form, AuthConfig config) {
        if (config.getPasswordFieldOverride() != null && !config.getPasswordFieldOverride().isBlank()) {
            return config.getPasswordFieldOverride().trim();
        }
        for (Map.Entry<String, String> entry : form.getInputs().entrySet()) {
            if ("password".equalsIgnoreCase(entry.getValue())) return entry.getKey();
        }
        return null;
    }

    private Map<String, String> buildFormPayload(FormInfo form, AuthConfig config, String userField, String passField) {
        Map<String, String> payload = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : form.getInputs().entrySet()) {
            String name = entry.getKey();
            String type = entry.getValue() == null ? "" : entry.getValue().toLowerCase(Locale.ROOT);
            if ("submit".equals(type) || "button".equals(type) || "reset".equals(type)) continue;
            payload.put(name, form.getDefaultValues().getOrDefault(name, ""));
        }
        payload.put(userField, config.getUsername() == null ? "" : config.getUsername());
        payload.put(passField, new String(config.getPassword()));

        String submitName = config.getSubmitFieldOverride();
        if (submitName != null && !submitName.isBlank()) {
            payload.put(submitName.trim(), form.getDefaultValues().getOrDefault(submitName.trim(), "Login"));
        } else {
            for (Map.Entry<String, String> entry : form.getInputs().entrySet()) {
                if ("submit".equalsIgnoreCase(entry.getValue())) {
                    payload.put(entry.getKey(), form.getDefaultValues().getOrDefault(entry.getKey(), "Login"));
                    break;
                }
            }
        }
        return payload;
    }

    private boolean isExplicitFailure(HttpResponseData resp, String body, AuthConfig config) {
        if (resp.getStatusCode() == 401 || resp.getStatusCode() == 403) return true;
        String lower = body.toLowerCase(Locale.ROOT);
        if (config.getFailureIndicator() != null && !config.getFailureIndicator().isBlank()
                && lower.contains(config.getFailureIndicator().trim().toLowerCase(Locale.ROOT))) {
            return true;
        }
        return FAILURE_TEXT_MARKERS.stream().anyMatch(lower::contains);
    }

    private boolean matchesSuccessIndicator(AuthConfig config, HttpResponseData resp, String lowerBody) {
        String indicator = config.getSuccessIndicator();
        if (indicator == null || indicator.isBlank()) return false;
        String trimmed = indicator.trim().toLowerCase(Locale.ROOT);
        String finalUrl = resp.getUrl() == null ? "" : resp.getUrl().toString().toLowerCase(Locale.ROOT);
        return lowerBody.contains(trimmed) || finalUrl.contains(trimmed);
    }

    private boolean containsPasswordForm(String html) {
        if (html == null || html.isBlank()) return false;
        return !Jsoup.parse(html).select("form input[type=password]").isEmpty();
    }

    private boolean isAtLoginPath(URI current, URI loginUri, URI formAction) {
        String curPath = OriginUtil.normalizedPath(current);
        return curPath.equals(OriginUtil.normalizedPath(loginUri))
                || (formAction != null && curPath.equals(OriginUtil.normalizedPath(formAction)));
    }

    private boolean looksLikeJsLogin(String html) {
        String lower = html.toLowerCase(Locale.ROOT);
        return (lower.contains("<div id=\"root\"") || lower.contains("<div id=\"app\""))
                && !containsPasswordForm(html);
    }

    private static String urlEncode(Map<String, String> params) {
        List<String> pairs = new ArrayList<>(params.size());
        for (Map.Entry<String, String> e : params.entrySet()) {
            pairs.add(URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8) + "="
                    + URLEncoder.encode(e.getValue() == null ? "" : e.getValue(), StandardCharsets.UTF_8));
        }
        return String.join("&", pairs);
    }

    private static URI appendQuery(URI base, String encodedQuery) {
        if (base == null) return null;
        String baseStr = base.toString();
        int q = baseStr.indexOf('?');
        String clean = q >= 0 ? baseStr.substring(0, q) : baseStr;
        return URI.create(clean + "?" + encodedQuery);
    }

    private static URI parseHttpUri(String raw) {
        if (raw == null || raw.isBlank()) return null;
        try {
            URI uri = URI.create(raw.trim());
            String s = uri.getScheme();
            return ("http".equalsIgnoreCase(s) || "https".equalsIgnoreCase(s)) && uri.getHost() != null ? uri : null;
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    private static boolean sameOrigin(URI a, URI b, boolean allowSubdomains) {
        URI oa = OriginUtil.normalizeOrigin(a);
        URI ob = OriginUtil.normalizeOrigin(b);
        if (oa == null || ob == null) return false;
        if (!oa.getScheme().equals(ob.getScheme()) || oa.getPort() != ob.getPort()) return false;
        return oa.getHost().equals(ob.getHost()) || (allowSubdomains && ob.getHost().endsWith("." + oa.getHost()));
    }

    private static void checkCancelled() {
        if (Thread.currentThread().isInterrupted()) throw new CancellationException("The scan was cancelled.");
    }

    public record AuthAttemptResult(AuthState state, AuthSession session, URI landingUri,
                                    String summary, String mfaReason) {
        public static AuthAttemptResult of(AuthState state, AuthSession session, URI landingUri,
                                           String summary, String mfaReason) {
            return new AuthAttemptResult(state, session, landingUri, summary, mfaReason);
        }
    }

    public record RegistrationResult(boolean attempted, boolean succeeded, AuthState state,
                                     AuthSession session, URI landingUri,
                                     String registeredUsername, String registeredEmail, char[] registeredPassword,
                                     String registrationUrl, String detail) { }

    /**
     * Attempts a single bounded registration using a crawl-discovered registration form and a
     * synthetic {@code testing<digits>} identity (with {@code password == username}).
     * Stops immediately if MFA, CAPTCHA, or email/SMS verification is encountered.
     */
    public RegistrationResult register(AuthDiscoveryService.DiscoveredAuthForm discoveredRegForm,
                                         AuthConfig config, ScanContext rootContext, URI protectedProbeUri) {
        if (discoveredRegForm == null || rootContext == null || httpService == null || htmlAnalysisService == null) {
            return new RegistrationResult(false, false, AuthState.NOT_CONFIGURED, null, null, null, null, new char[0], null,
                    "No crawl-discovered registration form available.");
        }
        URI regUri = discoveredRegForm.pageUrl() != null ? discoveredRegForm.pageUrl() : discoveredRegForm.actionUrl();
        if (regUri == null) {
            return new RegistrationResult(false, false, AuthState.AUTH_FAILED, null, null, null, null, new char[0], null,
                    "Discovered registration form lacks a valid URL.");
        }
        ScanPolicy policy = rootContext.getPolicy() == null ? ScanPolicy.safeDefaults() : rootContext.getPolicy();
        URI targetUri = rootContext.getTarget() != null ? parseHttpUri(rootContext.getTarget().getUrl()) : regUri;
        if (policy.isSameOriginOnly() && targetUri != null && !sameOrigin(targetUri, regUri, policy.isAllowSubdomains())) {
            return new RegistrationResult(false, false, AuthState.AUTH_FAILED, null, null, null, null, new char[0], regUri.toString(),
                    "Registration URL is outside scan scope.");
        }
        if (!rootContext.hasRemainingRequestBudget()) {
            return new RegistrationResult(false, false, AuthState.AUTH_FAILED, null, null, null, null, new char[0], regUri.toString(),
                    "Request budget exhausted before registration.");
        }

        AuthSession session = new AuthSession(regUri, config == null ? "auto-reg" : config.getProfileId());
        ScanContext regContext = rootContext.createChildContext(AccessContext.AUTHENTICATED, session);
        String syntheticUser = "testscan" + ThreadLocalRandom.current().nextInt(100000, 999999);

        try {
            checkCancelled();
            HttpResponseData regPage = httpService.execute(regUri, "GET", regContext, Map.of());
            String regBody = regPage.getBody() == null ? "" : regPage.getBody();
            String preMfa = detectMfaReason(regBody, regPage.getUrl());
            if (preMfa != null) {
                session.clear();
                return new RegistrationResult(true, false, AuthState.MFA_REQUIRED, null, regPage.getUrl(),
                        null, null, new char[0], regUri.toString(), preMfa);
            }
            String preIntervention = detectInterventionReason(regBody, regPage.getUrl());
            if (preIntervention != null) {
                session.clear();
                return new RegistrationResult(true, false, AuthState.AUTHENTICATION_INTERVENTION_REQUIRED, null, regPage.getUrl(),
                        null, null, new char[0], regUri.toString(), preIntervention);
            }

            List<FormInfo> forms = htmlAnalysisService.analyze(regPage, 0).getForms();
            FormInfo regForm = forms.stream()
                    .filter(f -> f.getInputs().values().stream().anyMatch("password"::equalsIgnoreCase))
                    .findFirst().orElse(null);
            if (regForm == null) {
                session.clear();
                return new RegistrationResult(true, false, AuthState.AUTH_FAILED, null, regPage.getUrl(),
                        null, null, new char[0], regUri.toString(), "No HTML registration form found on " + regUri + ".");
            }
            String method = regForm.getMethod() == null ? "POST" : regForm.getMethod().toUpperCase(Locale.ROOT);
            if (!"POST".equals(method) && !"GET".equals(method)) {
                session.clear();
                return new RegistrationResult(true, false, AuthState.UNSUPPORTED, null, regPage.getUrl(),
                        null, null, new char[0], regUri.toString(), "Unsupported registration form method: " + method);
            }
            if (!regContext.hasRemainingRequestBudget()) {
                session.clear();
                return new RegistrationResult(true, false, AuthState.AUTH_FAILED, null, regPage.getUrl(),
                        null, null, new char[0], regUri.toString(), "Request budget exhausted before registration submission.");
            }

            Map<String, String> payload = new LinkedHashMap<>();
            String effectiveLoginUser = null;
            String registeredEmail = null;
            for (Map.Entry<String, String> e : regForm.getInputs().entrySet()) {
                String name = e.getKey();
                String lowerName = name.toLowerCase(Locale.ROOT);
                String type = e.getValue() == null ? "" : e.getValue().toLowerCase(Locale.ROOT);
                if ("submit".equals(type) || "button".equals(type) || "reset".equals(type)) continue;
                if ("password".equals(type)) {
                    payload.put(name, syntheticUser);
                } else if ("email".equals(type) || lowerName.contains("email")) {
                    registeredEmail = syntheticUser + "@example.local";
                    payload.put(name, registeredEmail);
                } else if ("text".equals(type) || type.isBlank()) {
                    payload.put(name, syntheticUser);
                    if (lowerName.contains("user") || effectiveLoginUser == null) {
                        effectiveLoginUser = syntheticUser;
                    }
                } else {
                    payload.put(name, regForm.getDefaultValues().getOrDefault(name, ""));
                }
            }
            if (effectiveLoginUser == null) {
                effectiveLoginUser = registeredEmail != null ? registeredEmail : syntheticUser;
            }

            HttpResponseData submitResp;
            if ("POST".equals(method)) {
                submitResp = httpService.executeAuthPost(regForm.getAction(), regUri,
                        urlEncode(payload).getBytes(StandardCharsets.UTF_8), regContext);
            } else {
                submitResp = httpService.execute(appendQuery(regForm.getAction(), urlEncode(payload)), "GET", regContext, Map.of());
            }

            String submitBody = submitResp.getBody() == null ? "" : submitResp.getBody();
            String postMfa = detectMfaReason(submitBody, submitResp.getUrl());
            if (postMfa != null) {
                session.clear();
                return new RegistrationResult(true, false, AuthState.MFA_REQUIRED, null, submitResp.getUrl(),
                        null, null, new char[0], regUri.toString(), postMfa);
            }
            String postIntervention = detectInterventionReason(submitBody, submitResp.getUrl());
            if (postIntervention != null) {
                session.clear();
                return new RegistrationResult(true, false, AuthState.AUTHENTICATION_INTERVENTION_REQUIRED, null, submitResp.getUrl(),
                        null, null, new char[0], regUri.toString(), postIntervention);
            }

            AuthConfig probeCfg = config == null ? new AuthConfig() : config;
            if (submitResp.getStatusCode() >= 400 || isExplicitFailure(submitResp, submitBody, probeCfg)) {
                session.clear();
                return new RegistrationResult(true, false, AuthState.AUTH_FAILED, null, submitResp.getUrl(),
                        null, null, new char[0], regUri.toString(),
                        "Registration failed (HTTP " + submitResp.getStatusCode() + ").");
            }

            boolean loggedInDirectly = validateAuthenticatedSession(probeCfg, regContext, regUri, regForm.getAction(),
                    submitResp, submitBody, protectedProbeUri);
            if (loggedInDirectly && !session.isEmpty()) {
                session.setActive(true);
                return new RegistrationResult(true, true, AuthState.AUTHENTICATED, session, submitResp.getUrl(),
                        effectiveLoginUser, registeredEmail, syntheticUser.toCharArray(), regUri.toString(),
                        "Registered synthetic account '" + effectiveLoginUser + "' and established authenticated session.");
            }
            session.clear();
            return new RegistrationResult(true, true, AuthState.AUTHENTICATING, null, submitResp.getUrl(),
                    effectiveLoginUser, registeredEmail, syntheticUser.toCharArray(), regUri.toString(),
                    "Registered synthetic account '" + effectiveLoginUser + "' at " + regUri + ".");
        } catch (CancellationException ex) {
            session.clear();
            throw ex;
        } catch (ScanException ex) {
            session.clear();
            return new RegistrationResult(true, false, AuthState.AUTH_FAILED, null, regUri,
                    null, null, new char[0], regUri.toString(), "Registration request failed: " + ex.getMessage());
        }
    }
}
