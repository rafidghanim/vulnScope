package com.vulnscope.injection;

import com.vulnscope.injection.InjectionProbe.ParameterLocation;
import com.vulnscope.model.Endpoint;
import com.vulnscope.model.EndpointSource;
import com.vulnscope.model.FormInfo;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.VerificationConfig;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Unified parameter target discovery across GET query strings, GET forms, and opt-in safe POST forms.
 */
public final class ParameterTargetExtractor {
    private static final Set<String> AUTH_ACTION_KEYWORDS = Set.of(
            "login", "signin", "signup", "register", "logout", "signout");
    private static final Set<String> CREDENTIAL_OR_PAYMENT_INPUTS = Set.of(
            "password", "passwd", "cvv", "card_number", "cardnumber", "credit_card", "ssn");
    private static final Set<String> DESTRUCTIVE_ACTION_VERBS = Set.of(
            "checkout", "payment", "pay", "delete", "remove", "transfer", "cancel", "refund",
            "deactivate", "suspend", "grant", "revoke", "privilege", "destroy", "wipe", "purge",
            "update_password", "change_password", "reset_password");
    private static final Set<String> CONSERVATIVE_PATH_DOMAINS = Set.of(
            "admin", "billing", "purchase", "account");
    private static final Set<String> BENIGN_QUERY_SUFFIXES = Set.of(
            "/search", "/filter", "/query", "/lookup", "/list", "/find");

    private ParameterTargetExtractor() { }

    /** Discovers all eligible GET targets and, when opted in, non-sensitive POST form targets. */
    public static List<InjectionTarget> extract(ScanContext context) {
        if (context == null) return List.of();
        List<InjectionTarget> targets = new ArrayList<>();
        VerificationConfig cfg = context.getVerificationConfig();

        // Index GET form defaults and non-fuzzable button/submit inputs by normalized action path
        Map<String, FormInfo> getFormsByPath = new LinkedHashMap<>();
        for (FormInfo form : context.getForms()) {
            if (form == null || form.getAction() == null || !"GET".equalsIgnoreCase(form.getMethod())) continue;
            getFormsByPath.putIfAbsent(normalizedPathKey(form.getAction()), form);
        }

        Set<String> seenGetTargets = new java.util.LinkedHashSet<>();
        for (Endpoint endpoint : context.getEndpoints()) {
            if (endpoint == null || endpoint.getSource() == EndpointSource.SPA_ROUTE || endpoint.getUri() == null) continue;
            if (!"GET".equalsIgnoreCase(endpoint.getMethod()) || endpoint.getParameters().isEmpty()) continue;
            FormInfo matchingForm = getFormsByPath.get(normalizedPathKey(endpoint.getUri()));
            Map<String, String> baseParams = extractQueryDefaults(endpoint.getUri(), endpoint.getParameters());
            if (matchingForm != null) {
                for (Map.Entry<String, String> def : matchingForm.getDefaultValues().entrySet()) {
                    if (def.getKey() != null && !def.getKey().isBlank()
                            && baseParams.getOrDefault(def.getKey(), "").isEmpty()
                            && def.getValue() != null && !def.getValue().isEmpty()) {
                        baseParams.put(def.getKey(), def.getValue());
                    }
                }
            }
            for (String param : endpoint.getParameters()) {
                if (matchingForm != null && isNonFuzzableInputType(matchingForm.getInputs().get(param))) continue;
                String targetKey = normalizedPathKey(endpoint.getUri()) + "|" + param;
                if (seenGetTargets.add(targetKey)) {
                    targets.add(new InjectionTarget(endpoint.getUri(), "GET", ParameterLocation.QUERY,
                            null, param, baseParams));
                }
            }
        }

        if (cfg.isSafePostVerificationEnabled()) {
            for (FormInfo form : context.getForms()) {
                if (form == null || form.getAction() == null || !"POST".equalsIgnoreCase(form.getMethod())) continue;
                if (!cfg.isAllowSensitiveForms() && isSensitiveForm(form)) continue;
                String enctype = form.getEnctype().toLowerCase(Locale.ROOT);
                ParameterLocation location;
                if (enctype.contains("application/x-www-form-urlencoded")) {
                    location = ParameterLocation.FORM_URLENCODED;
                } else if (enctype.contains("multipart/form-data")) {
                    location = ParameterLocation.MULTIPART_FORM;
                } else {
                    continue;
                }
                Map<String, String> baseParams = new LinkedHashMap<>();
                for (String name : form.getInputs().keySet()) {
                    baseParams.put(name, form.getDefaultValues().getOrDefault(name, ""));
                }
                for (String param : form.getInputs().keySet()) {
                    if (isNonFuzzableInputType(form.getInputs().get(param))) continue;
                    targets.add(new InjectionTarget(form.getAction(), "POST", location,
                            form.getEnctype(), param, baseParams));
                }
            }
        }
        return targets;
    }

    private static boolean isNonFuzzableInputType(String rawType) {
        if (rawType == null) return false;
        String type = rawType.toLowerCase(Locale.ROOT);
        return "submit".equals(type) || "button".equals(type) || "reset".equals(type) || "image".equals(type);
    }

    private static String normalizedPathKey(URI uri) {
        if (uri == null || uri.getPath() == null || uri.getPath().isBlank()) return "/";
        return uri.getPath();
    }

    /** Builds a GET URI replacing or appending {@code targetParam} with {@code rawValue}. */
    public static URI withQueryParam(URI uri, String targetParam, String rawValue) {
        if (uri == null || targetParam == null || targetParam.isBlank()) return null;
        Map<String, String> defaults = extractQueryDefaults(uri, Set.of(targetParam));
        InjectionTarget target = new InjectionTarget(uri, "GET", ParameterLocation.QUERY, null, targetParam, defaults);
        return target.buildGetUri(rawValue);
    }

    public static boolean isSensitiveForm(FormInfo form) {
        if (form == null) return true;
        String actionPath = form.getAction() == null || form.getAction().getPath() == null
                ? "" : form.getAction().getPath().toLowerCase(Locale.ROOT);
        for (String kw : AUTH_ACTION_KEYWORDS) {
            if (containsPathToken(actionPath, kw)) return true;
        }
        for (String kw : DESTRUCTIVE_ACTION_VERBS) {
            if (containsPathToken(actionPath, kw)) return true;
        }
        for (Map.Entry<String, String> input : form.getInputs().entrySet()) {
            String name = input.getKey() == null ? "" : input.getKey().toLowerCase(Locale.ROOT);
            String type = input.getValue() == null ? "" : input.getValue().toLowerCase(Locale.ROOT);
            if ("password".equals(type)) return true;
            for (String kw : CREDENTIAL_OR_PAYMENT_INPUTS) {
                if (name.contains(kw)) return true;
            }
            for (String kw : DESTRUCTIVE_ACTION_VERBS) {
                if (containsIdentifierToken(name, kw)) return true;
            }
            if ("submit".equals(type) || "button".equals(type)) {
                String defVal = form.getDefaultValues().getOrDefault(input.getKey(), "").toLowerCase(Locale.ROOT);
                for (String kw : DESTRUCTIVE_ACTION_VERBS) {
                    if (containsIdentifierToken(defVal, kw)) return true;
                }
            }
        }
        boolean isBenignQueryAction = BENIGN_QUERY_SUFFIXES.stream().anyMatch(actionPath::endsWith);
        if (!isBenignQueryAction) {
            for (String domain : CONSERVATIVE_PATH_DOMAINS) {
                if (containsPathToken(actionPath, domain)) return true;
            }
        }
        return false;
    }

    private static boolean containsPathToken(String path, String token) {
        for (String seg : path.split("/")) {
            if (seg.equals(token) || seg.startsWith(token + "-") || seg.endsWith("-" + token)
                    || seg.startsWith(token + "_") || seg.endsWith("_" + token)) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsIdentifierToken(String name, String token) {
        for (String part : name.split("[^a-z0-9]+")) {
            if (part.equals(token)) return true;
        }
        return false;
    }

    private static Map<String, String> extractQueryDefaults(URI uri, Set<String> params) {
        LinkedHashMap<String, String> defaults = new LinkedHashMap<>();
        for (String p : params) defaults.put(p, "");
        String rawQuery = uri.getRawQuery();
        if (rawQuery != null && !rawQuery.isBlank()) {
            for (String pair : rawQuery.split("&")) {
                int eq = pair.indexOf('=');
                String key = URLDecoder.decode(eq >= 0 ? pair.substring(0, eq) : pair, StandardCharsets.UTF_8);
                String val = eq >= 0 ? URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8) : "";
                defaults.put(key, val);
            }
        }
        return defaults;
    }
}
