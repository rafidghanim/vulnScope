package com.vulnscope.auth;

import com.vulnscope.exception.ScanException;
import com.vulnscope.model.Endpoint;
import com.vulnscope.model.FormInfo;
import com.vulnscope.model.HtmlAnalysisResult;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.service.HtmlAnalysisService;
import com.vulnscope.service.HttpService;
import com.vulnscope.util.OriginUtil;
import java.net.URI;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;

/**
 * Automatically discovers and ranks HTML login and registration forms from Phase A crawl
 * observations (responses, forms, links, and redirects) within the configured scope and budget.
 * Never performs blind path brute-forcing.
 */
public class AuthDiscoveryService {
    private static final int MAX_FOLLOWUP_AUTH_FETCHES = 3;
    private static final List<String> LOGIN_URL_HINTS = List.of(
            "login", "signin", "sign-in", "log-in", "auth", "session", "logon");
    private static final List<String> REGISTER_URL_HINTS = List.of(
            "register", "signup", "sign-up", "create-account", "create_account", "join", "onboard");
    private static final List<String> RESET_URL_HINTS = List.of(
            "forgot", "reset", "recover", "password-reset", "password_reset");
    private static final Set<String> CSRF_FIELD_HINTS = Set.of(
            "csrf", "csrf_token", "_csrf", "csrftoken", "_token", "authenticity_token", "__requestverificationtoken");

    public enum AuthFormKind { LOGIN, REGISTRATION, OTHER }

    public record DiscoveredAuthForm(
            FormInfo form,
            URI pageUrl,
            URI actionUrl,
            int score,
            List<String> evidenceReasons,
            boolean hasCsrfField,
            AuthFormKind kind) { }

    public record AuthDiscoveryResult(
            DiscoveredAuthForm bestLoginForm,
            List<DiscoveredAuthForm> loginCandidates,
            List<DiscoveredAuthForm> registrationForms,
            boolean authenticationRelevant,
            String summary) { }

    public AuthDiscoveryResult discover(ScanContext rootContext, ScanPolicy policy,
                                        HttpService httpService, HtmlAnalysisService htmlAnalysisService,
                                        BooleanSupplier cancelled) throws ScanException {
        return discover(rootContext, policy, httpService, htmlAnalysisService, cancelled, false);
    }

    public AuthDiscoveryResult discover(ScanContext rootContext, ScanPolicy policy,
                                        HttpService httpService, HtmlAnalysisService htmlAnalysisService,
                                        BooleanSupplier cancelled, boolean includeRegistrationFollowups) throws ScanException {
        if (rootContext == null) {
            return new AuthDiscoveryResult(null, List.of(), List.of(), false, "No scan context available.");
        }
        ScanPolicy effectivePolicy = policy == null ? ScanPolicy.safeDefaults() : policy;
        URI targetUri = rootContext.getTarget() != null ? parseHttpUri(rootContext.getTarget().getUrl()) : null;

        Set<String> fetchedUrls = new LinkedHashSet<>();
        List<HttpResponseData> inspectedResponses = new ArrayList<>(rootContext.getResponses());
        for (HttpResponseData resp : inspectedResponses) {
            if (resp != null && resp.getUrl() != null) {
                fetchedUrls.add(OriginUtil.endpointIdentity(resp.getUrl(), "GET"));
            }
        }

        List<DiscoveredAuthForm> loginCandidates = new ArrayList<>();
        List<DiscoveredAuthForm> registrationForms = new ArrayList<>();
        boolean sawProtectedDenial = false;

        for (HttpResponseData resp : inspectedResponses) {
            if (resp == null) continue;
            if (resp.getStatusCode() == 401 || resp.getStatusCode() == 403) {
                sawProtectedDenial = true;
            }
            classifyResponseForms(resp, targetUri, effectivePolicy, htmlAnalysisService, loginCandidates, registrationForms);
        }

        // Also inspect any already-discovered form objects directly if no response body matched
        if (loginCandidates.isEmpty()) {
            for (FormInfo form : rootContext.getForms()) {
                DiscoveredAuthForm scored = scoreForm(form, null, targetUri, effectivePolicy, false);
                if (scored != null && scored.kind() == AuthFormKind.LOGIN && scored.score() > 0) {
                    loginCandidates.add(scored);
                } else if (scored != null && scored.kind() == AuthFormKind.REGISTRATION) {
                    registrationForms.add(scored);
                }
            }
        }

        // Bounded follow-up fetch ONLY for links/redirects already observed in Phase A
        if ((loginCandidates.isEmpty() || (includeRegistrationFollowups && registrationForms.isEmpty()))
                && httpService != null && htmlAnalysisService != null) {
            int followups = 0;
            for (Endpoint ep : rootContext.getEndpoints()) {
                if (cancelled != null && cancelled.getAsBoolean()) {
                    throw new ScanException("The scan was cancelled.");
                }
                if (followups >= MAX_FOLLOWUP_AUTH_FETCHES || !rootContext.hasRemainingRequestBudget()) break;
                if (ep == null || ep.getUri() == null || !"GET".equalsIgnoreCase(ep.getMethod())) continue;
                if (ep.getStatusCode() == 401 || ep.getStatusCode() == 403) sawProtectedDenial = true;
                URI epUri = ep.getUri();
                if (!inScope(targetUri, epUri, effectivePolicy)) continue;
                boolean loginLink = looksLikeLoginUrl(epUri);
                boolean registerLink = includeRegistrationFollowups && looksLikeRegisterUrl(epUri);
                if (!loginLink && !registerLink) continue;
                String key = OriginUtil.endpointIdentity(epUri, "GET");
                if (fetchedUrls.contains(key)) continue;

                followups++;
                fetchedUrls.add(key);
                try {
                    HttpResponseData resp = httpService.execute(epUri, "GET", rootContext, Map.of());
                    classifyResponseForms(resp, targetUri, effectivePolicy, htmlAnalysisService, loginCandidates, registrationForms);
                } catch (ScanException ex) {
                    if (cancelled != null && cancelled.getAsBoolean()) throw ex;
                }
            }
        }

        loginCandidates.sort(Comparator.comparingInt(DiscoveredAuthForm::score).reversed());
        registrationForms.sort(Comparator.comparingInt(DiscoveredAuthForm::score).reversed());
        DiscoveredAuthForm best = loginCandidates.isEmpty() ? null : loginCandidates.getFirst();
        boolean relevant = best != null || sawProtectedDenial;
        String summary = best != null
                ? "Discovered login form at " + best.pageUrl() + " (" + String.join(", ", best.evidenceReasons()) + ")."
                : (sawProtectedDenial
                    ? "Detected protected route denial (401/403) without an HTML login form."
                    : "No login form or authentication requirement discovered.");
        return new AuthDiscoveryResult(best, List.copyOf(loginCandidates), List.copyOf(registrationForms), relevant, summary);
    }

    /** Ranks forms already extracted on a login page so login forms beat search/registration forms. */
    public static DiscoveredAuthForm selectBestLoginForm(List<FormInfo> forms, String html, URI pageUrl,
                                                         URI targetUri, ScanPolicy policy) {
        if (forms == null || forms.isEmpty()) return null;
        Document doc = html == null || html.isBlank() ? null : Jsoup.parse(html, pageUrl == null ? "" : pageUrl.toString());
        List<Element> domForms = doc == null ? List.of() : doc.select("form");
        List<DiscoveredAuthForm> scored = new ArrayList<>();
        for (int i = 0; i < forms.size(); i++) {
            FormInfo form = forms.get(i);
            Element domForm = i < domForms.size() ? domForms.get(i) : null;
            DiscoveredAuthForm candidate = scoreForm(form, domForm, targetUri, policy, false);
            if (candidate != null && candidate.kind() == AuthFormKind.LOGIN && candidate.score() > 0) {
                scored.add(candidate);
            }
        }
        scored.sort(Comparator.comparingInt(DiscoveredAuthForm::score).reversed());
        return scored.isEmpty() ? null : scored.getFirst();
    }

    private void classifyResponseForms(HttpResponseData resp, URI targetUri, ScanPolicy policy,
                                       HtmlAnalysisService htmlAnalysisService,
                                       List<DiscoveredAuthForm> loginCandidates,
                                       List<DiscoveredAuthForm> registrationForms) {
        if (resp == null || resp.getUrl() == null || resp.getBody() == null || resp.getBody().isBlank()) return;
        if (!inScope(targetUri, resp.getUrl(), policy)) return;
        boolean redirectedFromProtected = resp.getRedirectChain() != null && !resp.getRedirectChain().isEmpty();
        HtmlAnalysisResult analysis = htmlAnalysisService != null
                ? htmlAnalysisService.analyze(resp, 0) : new HtmlAnalysisResult();
        Document doc = Jsoup.parse(resp.getBody(), resp.getUrl().toString());
        List<Element> domForms = doc.select("form");
        List<FormInfo> forms = analysis.getForms();
        for (int i = 0; i < forms.size(); i++) {
            FormInfo form = forms.get(i);
            Element domForm = i < domForms.size() ? domForms.get(i) : null;
            DiscoveredAuthForm scored = scoreForm(form, domForm, targetUri, policy, redirectedFromProtected);
            if (scored == null) continue;
            if (scored.kind() == AuthFormKind.LOGIN && scored.score() > 0) {
                loginCandidates.add(scored);
            } else if (scored.kind() == AuthFormKind.REGISTRATION) {
                registrationForms.add(scored);
            }
        }
    }

    static DiscoveredAuthForm scoreForm(FormInfo form, Element domForm, URI targetUri, ScanPolicy policy,
                                        boolean redirectedFromProtected) {
        if (form == null) return null;
        URI pageUrl = form.getSourcePage();
        URI actionUrl = form.getAction() != null ? form.getAction() : pageUrl;
        if (actionUrl == null || !inScope(targetUri, actionUrl, policy)) {
            return null;
        }
        if (pageUrl != null && !inScope(targetUri, pageUrl, policy)) {
            return null;
        }

        int passwordCount = 0;
        boolean hasUserLikeField = false;
        boolean hasCsrfField = false;
        for (Map.Entry<String, String> e : form.getInputs().entrySet()) {
            String name = e.getKey() == null ? "" : e.getKey().toLowerCase(Locale.ROOT);
            String type = e.getValue() == null ? "" : e.getValue().toLowerCase(Locale.ROOT);
            if ("password".equals(type)) passwordCount++;
            if ("email".equals(type) || name.contains("user") || name.contains("email")
                    || name.contains("login") || name.contains("account")) {
                hasUserLikeField = true;
            }
            if ("hidden".equals(type) && CSRF_FIELD_HINTS.stream().anyMatch(name::contains)) {
                hasCsrfField = true;
            }
        }
        if (passwordCount == 0) {
            return new DiscoveredAuthForm(form, pageUrl, actionUrl, 0, List.of(), hasCsrfField, AuthFormKind.OTHER);
        }

        String pagePath = pathLower(pageUrl);
        String actionPath = pathLower(actionUrl);
        String combinedText = domForm == null ? "" : domForm.text().toLowerCase(Locale.ROOT);
        String formAttrs = domForm == null ? "" : (domForm.id() + " " + domForm.className()).toLowerCase(Locale.ROOT);

        boolean hasRegisterHint = REGISTER_URL_HINTS.stream().anyMatch(h -> pagePath.contains(h) || actionPath.contains(h) || formAttrs.contains(h));
        boolean hasResetHint = RESET_URL_HINTS.stream().anyMatch(h -> pagePath.contains(h) || actionPath.contains(h));
        if (passwordCount >= 2 || hasRegisterHint || hasResetHint) {
            List<String> regReasons = new ArrayList<>();
            if (passwordCount >= 2) regReasons.add("multiple password fields");
            if (hasRegisterHint) regReasons.add("registration route/attribute hint");
            if (hasResetHint) regReasons.add("password reset hint");
            return new DiscoveredAuthForm(form, pageUrl, actionUrl, 20, List.copyOf(regReasons), hasCsrfField,
                    hasRegisterHint || passwordCount >= 2 ? AuthFormKind.REGISTRATION : AuthFormKind.OTHER);
        }

        int score = 30;
        List<String> reasons = new ArrayList<>();
        reasons.add("single password input");

        if (hasUserLikeField) {
            score += 20;
            reasons.add("username/email input");
        }
        if (domForm != null && !domForm.select("input[autocomplete=username], input[autocomplete=email], input[autocomplete=current-password]").isEmpty()) {
            score += 15;
            reasons.add("auth autocomplete attribute");
        }
        if (LOGIN_URL_HINTS.stream().anyMatch(h -> pagePath.contains(h) || actionPath.contains(h))) {
            score += 25;
            reasons.add("login URL/action path");
        }
        if (combinedText.contains("sign in") || combinedText.contains("log in") || combinedText.contains("login")) {
            score += 10;
            reasons.add("login form text/button");
        }
        if ("POST".equalsIgnoreCase(form.getMethod())) {
            score += 5;
            reasons.add("POST method");
        }
        if (hasCsrfField) {
            score += 5;
            reasons.add("hidden CSRF token");
        }
        if (redirectedFromProtected) {
            score += 15;
            reasons.add("redirected target");
        }

        return new DiscoveredAuthForm(form, pageUrl, actionUrl, score, List.copyOf(reasons), hasCsrfField, AuthFormKind.LOGIN);
    }

    private static boolean looksLikeLoginUrl(URI uri) {
        String path = pathLower(uri);
        return LOGIN_URL_HINTS.stream().anyMatch(path::contains)
                && REGISTER_URL_HINTS.stream().noneMatch(path::contains)
                && RESET_URL_HINTS.stream().noneMatch(path::contains);
    }

    private static boolean looksLikeRegisterUrl(URI uri) {
        String path = pathLower(uri);
        return REGISTER_URL_HINTS.stream().anyMatch(path::contains)
                && RESET_URL_HINTS.stream().noneMatch(path::contains);
    }

    private static String pathLower(URI uri) {
        return uri == null || uri.getPath() == null ? "" : uri.getPath().toLowerCase(Locale.ROOT);
    }

    private static boolean inScope(URI targetUri, URI candidate, ScanPolicy policy) {
        if (candidate == null) return false;
        URI oc = OriginUtil.normalizeOrigin(candidate);
        if (oc == null) return false;
        if (policy != null && !policy.isSameOriginOnly()) return true;
        if (targetUri == null) return true;
        URI ot = OriginUtil.normalizeOrigin(targetUri);
        if (ot == null) return false;
        if (!ot.getScheme().equals(oc.getScheme()) || ot.getPort() != oc.getPort()) return false;
        return ot.getHost().equals(oc.getHost())
                || (policy != null && policy.isAllowSubdomains() && oc.getHost().endsWith("." + ot.getHost()));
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
}
