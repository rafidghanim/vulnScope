package com.vulnscope.service;

import static org.junit.jupiter.api.Assertions.*;
import com.vulnscope.model.Endpoint;
import com.vulnscope.model.EndpointSource;
import com.vulnscope.model.ScanResult;
import com.vulnscope.model.ScanTarget;
import com.vulnscope.model.SecretCandidate;
import com.vulnscope.model.Finding;
import java.net.URI;
import java.time.LocalDateTime;
import java.util.List;
import org.junit.jupiter.api.Test;

class EndpointOwnershipTest {
    @Test void separatesOriginsAndAggregatesFragmentsAndParametersPerMethodPath() {
        EndpointQueryService service = new EndpointQueryService();
        List<Endpoint> endpoints = service.aggregate(List.of(
                endpoint("https://test.local/leet#top"), endpoint("https://test.local/leet#bottom"),
                endpoint("https://demo.local/leet"), endpoint("https://test.local/search?q=a"),
                endpoint("https://test.local/search?q=b&page=1"), endpoint("http://test.local:8080/leet")));
        assertEquals(4, endpoints.size());
        Endpoint search = endpoints.stream().filter(e -> e.getUri().getPath().equals("/search")).findFirst().orElseThrow();
        assertEquals(java.util.Set.of("q", "page"), search.getParameters());
        assertEquals(2, search.getObservedUrls().size());
        assertEquals(3, endpoints.stream().filter(e -> e.getUri().getPath().equals("/leet")).count());
        assertTrue(endpoints.stream().allMatch(endpoint -> endpoint.getOrigin() != null));
    }

    @Test void multipleScansOfSameSiteRemainDistinctInstances() {
        ScanResult first = scan("old", "/old"); ScanResult second = scan("new", "/leet");
        assertEquals(List.of("/old"), new EndpointQueryService().forScan(List.of(first, second), "old").stream().map(e -> e.getUri().getPath()).toList());
        assertEquals(List.of("/leet"), new EndpointQueryService().forScan(List.of(first, second), "new").stream().map(e -> e.getUri().getPath()).toList());
    }

    @Test void reconAndFindingQueriesNeverLeakAcrossSelectedScans() {
        ScanResult test = scan("test-scan", "/leet");
        ScanResult demo = scan("demo-scan", "/admin");
        SecretCandidate candidate = new SecretCandidate(); candidate.setScanId("test-scan"); candidate.setMaskedValue("ab****78");
        Finding finding = new Finding(); finding.setScanId("test-scan"); finding.setEndpoint("https://test.local/leet");
        test.setSecretCandidates(List.of(candidate)); test.setFindings(List.of(finding));

        assertEquals(1, new ReconQueryService().forScan(List.of(test, demo), "test-scan").size());
        assertTrue(new ReconQueryService().forScan(List.of(test, demo), "demo-scan").isEmpty());
        assertEquals(1, new FindingQueryService().forScan(List.of(test, demo), "test-scan").size());
        assertTrue(new FindingQueryService().forScan(List.of(test, demo), "demo-scan").isEmpty());
    }
    private Endpoint endpoint(String uri) { return new Endpoint(URI.create(uri), "GET", 1, EndpointSource.LINK, URI.create("https://test.local/")); }
    private ScanResult scan(String id, String path) { ScanResult result = new ScanResult(); result.setId(id); result.setTarget(new ScanTarget("https://test.local")); result.setTimestamp(LocalDateTime.now()); result.setEndpoints(List.of(endpoint("https://test.local" + path))); return result; }
}
