package com.vulnscope.service;

import com.vulnscope.model.Endpoint;
import com.vulnscope.model.ScanResult;
import com.vulnscope.util.OriginUtil;
import com.vulnscope.util.UrlNormalizer;
import java.net.URI;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

/**
 * Owns deterministic endpoint identity, parameter aggregation, observed-URL merging, and
 * scan-scoped lookup.
 */
public class EndpointQueryService {
    /** Aggregates endpoints by normalized origin, path, and method while preserving insertion order. */
    public List<Endpoint> aggregate(Collection<Endpoint> source) {
        Map<String, Endpoint> results = new LinkedHashMap<>();
        if (source != null) for (Endpoint endpoint : source) merge(results, endpoint);
        return new ArrayList<>(results.values());
    }

    /** Merges one observation into an identity-keyed accumulator. */
    public void merge(Map<String, Endpoint> results, Endpoint incoming) {
        if (incoming == null || incoming.getUri() == null) return;
        incoming.setOrigin(OriginUtil.normalizeOrigin(incoming.getUri()));
        LinkedHashSet<String> parameters = new LinkedHashSet<>(incoming.getParameters());
        parameters.addAll(UrlNormalizer.queryParameters(incoming.getUri()));
        incoming.setParameters(parameters);
        if (incoming.getObservedUrls().isEmpty()) incoming.setObservedUrls(List.of(incoming.getUri()));
        String key = OriginUtil.endpointIdentity(incoming.getUri(), incoming.getMethod());
        Endpoint existing = results.get(key);
        if (existing == null) { results.put(key, incoming); return; }
        parameters = new LinkedHashSet<>(existing.getParameters()); parameters.addAll(incoming.getParameters());
        existing.setParameters(parameters);
        List<URI> observed = new ArrayList<>(existing.getObservedUrls());
        for (URI uri : incoming.getObservedUrls()) if (!observed.contains(uri)) observed.add(uri);
        if (!observed.contains(incoming.getUri())) observed.add(incoming.getUri());
        existing.setObservedUrls(observed);
        if (existing.getStatusCode() == 0 && incoming.getStatusCode() != 0) existing.setStatusCode(incoming.getStatusCode());
        if ((existing.getContentType() == null || existing.getContentType().isBlank()) && incoming.getContentType() != null) existing.setContentType(incoming.getContentType());
        existing.setDepth(Math.min(existing.getDepth(), incoming.getDepth()));
    }

    /** Returns endpoints owned by exactly one scan ID. */
    public List<Endpoint> forScan(List<ScanResult> scans, String scanId) {
        if (scans == null || scanId == null) return List.of();
        return scans.stream().filter(scan -> scanId.equals(scan.getId())).findFirst().map(ScanResult::getEndpoints).orElse(List.of());
    }
}
