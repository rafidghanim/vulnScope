package com.vulnscope.verification;

import com.vulnscope.exception.ScanException;
import com.vulnscope.injection.InjectionProbe.ParameterLocation;
import com.vulnscope.injection.InjectionTarget;
import com.vulnscope.injection.ParameterTargetExtractor;
import com.vulnscope.injection.ProbeExecutor;
import com.vulnscope.model.Finding;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.service.HttpService;
import com.vulnscope.util.OriginUtil;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.CancellationException;

/** Shared URI and bounded HTTP probe helpers for vulnerability verifiers. */
final class ProbeUriBuilder {
    private ProbeUriBuilder() { }

    static URI parseEndpointUri(Finding finding) {
        if (finding == null || finding.getEndpoint() == null || finding.getEndpoint().isBlank()) return null;
        try {
            URI uri = URI.create(finding.getEndpoint());
            return (uri.getScheme() == null || uri.getRawAuthority() == null) ? null : uri;
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    static URI withQueryParam(URI uri, String targetParam, String rawValue) {
        if (uri == null || targetParam == null || targetParam.isBlank()) return null;
        String encoded = URLEncoder.encode(rawValue == null ? "" : rawValue, StandardCharsets.UTF_8);
        String query = uri.getRawQuery();
        StringBuilder updated = new StringBuilder();
        boolean replaced = false;
        if (query != null && !query.isBlank()) {
            for (String pair : query.split("&")) {
                if (!updated.isEmpty()) updated.append('&');
                int eq = pair.indexOf('=');
                String name = eq >= 0 ? pair.substring(0, eq) : pair;
                if (name.equals(targetParam)) {
                    updated.append(name).append('=').append(encoded);
                    replaced = true;
                } else {
                    updated.append(pair);
                }
            }
        }
        if (!replaced) {
            if (!updated.isEmpty()) updated.append('&');
            updated.append(URLEncoder.encode(targetParam, StandardCharsets.UTF_8)).append('=').append(encoded);
        }
        try {
            String path = uri.getRawPath() == null ? "" : uri.getRawPath();
            return URI.create(uri.getScheme() + "://" + uri.getRawAuthority() + path + "?" + updated);
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    /**
     * Sends a controlled verification probe preserving HTTP method, form defaults (such as
     * {@code Submit=Submit}), encoding, and session context.
     */
    static HttpResponseData sendFindingProbe(HttpService httpService, Finding finding, URI endpoint,
                                             String param, String value, ScanContext context) throws ScanException {
        if (httpService == null || endpoint == null || param == null || param.isBlank() || context == null) {
            return null;
        }
        String method = finding != null && "POST".equalsIgnoreCase(finding.getHttpMethod()) ? "POST" : "GET";
        String endpointPath = OriginUtil.normalizedPath(endpoint);
        for (InjectionTarget target : ParameterTargetExtractor.extract(context)) {
            if (method.equalsIgnoreCase(target.httpMethod())
                    && param.equals(target.targetParameter())
                    && endpointPath.equals(OriginUtil.normalizedPath(target.uri()))) {
                return ProbeExecutor.send(httpService, target, value, context, context.getPolicy());
            }
        }
        if ("POST".equals(method)) {
            InjectionTarget fallbackPost = new InjectionTarget(
                    endpoint, "POST", ParameterLocation.FORM_URLENCODED,
                    "application/x-www-form-urlencoded", param, Map.of());
            return ProbeExecutor.send(httpService, fallbackPost, value, context, context.getPolicy());
        }
        URI probeUri = withQueryParam(endpoint, param, value);
        return probeUri == null ? null : executeGet(httpService, probeUri, context, true, Map.of());
    }

    static HttpResponseData executeGet(HttpService httpService, URI uri, ScanContext context, boolean followRedirects,
                                       Map<String, String> headers) throws ScanException {
        if (Thread.currentThread().isInterrupted()) throw new CancellationException("The scan was cancelled.");
        ScanPolicy base = context.getPolicy() == null ? ScanPolicy.safeDefaults() : context.getPolicy();
        if (base.getRequestDelayMillis() > 0) {
            try {
                Thread.sleep(base.getRequestDelayMillis());
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw new CancellationException("The scan was cancelled.");
            }
        }
        return httpService.execute(uri, "GET", context, headers == null ? Map.of() : headers, followRedirects);
    }
}
