package com.vulnscope.injection;

import com.vulnscope.injection.InjectionProbe.ParameterLocation;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Normalized parameter injection target for GET query strings and safe POST forms,
 * preserving original parameter names, content type, and unrelated parameter values.
 */
public record InjectionTarget(
        URI uri,
        String httpMethod,
        ParameterLocation location,
        String contentType,
        String targetParameter,
        Map<String, String> baseParameters) {

    public InjectionTarget {
        baseParameters = baseParameters == null ? Map.of() : Map.copyOf(baseParameters);
    }

    public Map<String, String> withInjectedValue(String value) {
        LinkedHashMap<String, String> merged = new LinkedHashMap<>(baseParameters);
        merged.put(targetParameter, value == null ? "" : value);
        return merged;
    }

    public URI buildGetUri(String value) {
        Map<String, String> params = withInjectedValue(value);
        String encoded = encodeUrlParams(params);
        try {
            String path = uri.getRawPath() == null ? "" : uri.getRawPath();
            return URI.create(uri.getScheme() + "://" + uri.getRawAuthority() + path + "?" + encoded);
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    public byte[] buildUrlEncodedBody(String value) {
        return encodeUrlParams(withInjectedValue(value)).getBytes(StandardCharsets.UTF_8);
    }

    public byte[] buildMultipartBody(String boundary, String value) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> entry : withInjectedValue(value).entrySet()) {
            sb.append("--").append(boundary).append("\r\n");
            sb.append("Content-Disposition: form-data; name=\"")
                    .append(entry.getKey().replace("\"", ""))
                    .append("\"\r\n\r\n");
            sb.append(entry.getValue() == null ? "" : entry.getValue()).append("\r\n");
        }
        sb.append("--").append(boundary).append("--\r\n");
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static String encodeUrlParams(Map<String, String> params) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> entry : params.entrySet()) {
            if (!sb.isEmpty()) sb.append('&');
            sb.append(URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8))
                    .append('=')
                    .append(URLEncoder.encode(entry.getValue() == null ? "" : entry.getValue(), StandardCharsets.UTF_8));
        }
        return sb.toString();
    }
}
