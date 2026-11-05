package com.vulnscope.model;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Bounded HTTP response snapshot used only while an assessment is running.
 *
 * <p>It includes headers, cookies, body, redirects, timing, and validated TLS metadata. Response
 * bodies are consumed by analysis services but are intentionally absent from persisted
 * {@link ScanResult} objects.</p>
 */
public class HttpResponseData {
    private URI url;
    private String method;
    private int statusCode;
    private Map<String, List<String>> headers = new LinkedHashMap<>();
    private List<String> cookies = new ArrayList<>();
    private String body = "";
    private String contentType;
    private long contentLength = -1;
    private List<URI> redirectChain = new ArrayList<>();
    private long durationMillis;
    private TlsMetadata tlsMetadata;
    private boolean truncated;
    private boolean incomplete;
    private long receivedBytes;

    public URI getUrl() { return url; }
    public void setUrl(URI url) { this.url = url; }
    public String getMethod() { return method; }
    public void setMethod(String method) { this.method = method; }
    public int getStatusCode() { return statusCode; }
    public void setStatusCode(int statusCode) { this.statusCode = statusCode; }
    public Map<String, List<String>> getHeaders() { return headers == null ? Map.of() : headers; }
    public void setHeaders(Map<String, List<String>> headers) {
        this.headers = new LinkedHashMap<>();
        if (headers != null) headers.forEach((key, values) -> this.headers.put(key, new ArrayList<>(values)));
    }
    public List<String> getCookies() { return cookies == null ? List.of() : cookies; }
    public void setCookies(List<String> cookies) { this.cookies = cookies == null ? new ArrayList<>() : new ArrayList<>(cookies); }
    public String getBody() { return body == null ? "" : body; }
    public void setBody(String body) { this.body = body == null ? "" : body; }
    public String getContentType() { return contentType; }
    public void setContentType(String contentType) { this.contentType = contentType; }
    public long getContentLength() { return contentLength; }
    public void setContentLength(long contentLength) { this.contentLength = contentLength; }
    public List<URI> getRedirectChain() { return redirectChain == null ? List.of() : redirectChain; }
    public void setRedirectChain(List<URI> redirectChain) { this.redirectChain = redirectChain == null ? new ArrayList<>() : new ArrayList<>(redirectChain); }
    public long getDurationMillis() { return durationMillis; }
    public void setDurationMillis(long durationMillis) { this.durationMillis = durationMillis; }
    public TlsMetadata getTlsMetadata() { return tlsMetadata; }
    public void setTlsMetadata(TlsMetadata tlsMetadata) { this.tlsMetadata = tlsMetadata; }
    public boolean isTruncated() { return truncated; }
    public void setTruncated(boolean truncated) { this.truncated = truncated; }
    public boolean isIncomplete() { return incomplete; }
    public void setIncomplete(boolean incomplete) { this.incomplete = incomplete; }
    public long getReceivedBytes() { return receivedBytes; }
    public void setReceivedBytes(long receivedBytes) { this.receivedBytes = receivedBytes; }

    public List<String> headerValues(String name) {
        return getHeaders().entrySet().stream().filter(e -> e.getKey().equalsIgnoreCase(name))
                .flatMap(e -> e.getValue().stream()).toList();
    }
    public String firstHeader(String name) { return headerValues(name).stream().findFirst().orElse(""); }
}
