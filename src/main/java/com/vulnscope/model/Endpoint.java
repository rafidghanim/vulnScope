package com.vulnscope.model;

import java.net.URI;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Scan-owned representation of an observed HTTP method and normalized resource path.
 *
 * <p>The canonical URI, origin, discovery source, and source page preserve attribution.
 * Query parameter names and observed URLs are metadata; deterministic identity is computed from
 * normalized origin, normalized path, and uppercase method.</p>
 */
public class Endpoint {
    private URI uri;
    private String method = "GET";
    private Set<String> parameters = new LinkedHashSet<>();
    private int statusCode;
    private String contentType;
    private int depth;
    private EndpointSource source;
    private URI sourcePage;
    private URI origin;
    private java.util.List<URI> observedUrls = new java.util.ArrayList<>();
    private AccessContext accessContext = AccessContext.GUEST;
    private EndpointAuthClassification authClassification = EndpointAuthClassification.UNVERIFIED;

    public Endpoint() { }
    public Endpoint(URI uri, String method, int depth, EndpointSource source, URI sourcePage) {
        this.uri = uri; this.method = method; this.depth = depth; this.source = source; this.sourcePage = sourcePage;
        this.origin = com.vulnscope.util.OriginUtil.normalizeOrigin(uri);
        if (uri != null) this.observedUrls.add(uri);
    }
    public URI getUri() { return uri; }
    public void setUri(URI uri) { this.uri = uri; this.origin = com.vulnscope.util.OriginUtil.normalizeOrigin(uri); }
    public String getMethod() { return method; }
    public void setMethod(String method) { this.method = method; }
    public Set<String> getParameters() { return parameters == null ? Set.of() : parameters; }
    public void setParameters(Set<String> parameters) { this.parameters = parameters == null ? new LinkedHashSet<>() : new LinkedHashSet<>(parameters); }
    public int getStatusCode() { return statusCode; }
    public void setStatusCode(int statusCode) { this.statusCode = statusCode; }
    public String getContentType() { return contentType; }
    public void setContentType(String contentType) { this.contentType = contentType; }
    public int getDepth() { return depth; }
    public void setDepth(int depth) { this.depth = depth; }
    public EndpointSource getSource() { return source; }
    public void setSource(EndpointSource source) { this.source = source; }
    public URI getSourcePage() { return sourcePage; }
    public void setSourcePage(URI sourcePage) { this.sourcePage = sourcePage; }
    public URI getOrigin() { return origin; }
    public void setOrigin(URI origin) { this.origin = origin; }
    public URI getDiscoveredFrom() { return sourcePage; }
    public void setDiscoveredFrom(URI value) { sourcePage = value; }
    public java.util.List<URI> getObservedUrls() { return observedUrls == null ? java.util.List.of() : observedUrls; }
    public void setObservedUrls(java.util.List<URI> values) { observedUrls = values == null ? new java.util.ArrayList<>() : new java.util.ArrayList<>(values); }
    public AccessContext getAccessContext() { return accessContext == null ? AccessContext.GUEST : accessContext; }
    public void setAccessContext(AccessContext accessContext) { this.accessContext = accessContext == null ? AccessContext.GUEST : accessContext; }
    public EndpointAuthClassification getAuthClassification() { return authClassification == null ? EndpointAuthClassification.UNVERIFIED : authClassification; }
    public void setAuthClassification(EndpointAuthClassification authClassification) {
        this.authClassification = authClassification == null ? EndpointAuthClassification.UNVERIFIED : authClassification;
    }
}
