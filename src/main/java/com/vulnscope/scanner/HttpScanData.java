package com.vulnscope.scanner;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Legacy immutable HTTP snapshot consumed by the retained {@link TechnologyDetector} hierarchy. */
public class HttpScanData {
    private final URI uri;
    private final int statusCode;
    private final Map<String, List<String>> headers;
    private final String body;

    public HttpScanData(URI uri, int statusCode, Map<String, List<String>> headers, String body) {
        this.uri = uri;
        this.statusCode = statusCode;
        this.headers = new LinkedHashMap<>();
        headers.forEach((key, value) -> this.headers.put(key, new ArrayList<>(value)));
        this.body = body == null ? "" : body;
    }

    public URI getUri() { return uri; }
    public int getStatusCode() { return statusCode; }
    public Map<String, List<String>> getHeaders() { return headers; }
    public String getBody() { return body; }

    public List<String> headerValues(String name) {
        return headers.entrySet().stream()
                .filter(entry -> entry.getKey().equalsIgnoreCase(name))
                .flatMap(entry -> entry.getValue().stream()).toList();
    }

    public String firstHeader(String name) {
        return headerValues(name).stream().findFirst().orElse("");
    }
}
