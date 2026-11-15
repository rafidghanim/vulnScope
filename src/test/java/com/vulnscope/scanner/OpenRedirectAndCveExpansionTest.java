package com.vulnscope.scanner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import com.vulnscope.model.Endpoint;
import com.vulnscope.model.EndpointSource;
import com.vulnscope.model.Finding;
import com.vulnscope.model.FindingStatus;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.ScanResult;
import com.vulnscope.model.ScanTarget;
import com.vulnscope.model.Technology;
import com.vulnscope.model.TechnologyType;
import com.vulnscope.repository.JsonVulnerabilityRepository;
import com.vulnscope.service.DetectionEngine;
import com.vulnscope.service.HttpService;
import com.vulnscope.service.ScanEngine;
import com.vulnscope.service.ScanObserver;
import com.vulnscope.service.ServiceRegistry;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class OpenRedirectAndCveExpansionTest {
    private HttpServer appOne;
    private HttpServer appTwo;

    @AfterEach
    void stopServers() {
        if (appOne != null) appOne.stop(0);
        if (appTwo != null) appTwo.stop(0);
    }

    @Test
    void detectsOpenRedirectAcrossTwoIndependentGenericAppsWithoutFalsePositives() throws Exception {
        // Application 1: generic corporate portal with vulnerable /go?next= and safe /safe?url= (same-origin) + /blocked?to= (400)
        appOne = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        appOne.setExecutor(Executors.newCachedThreadPool());
        int port1 = appOne.getAddress().getPort();
        appOne.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            String rawQuery = ex.getRequestURI().getRawQuery();
            if ("/go".equals(path) && rawQuery != null && rawQuery.contains("next=")) {
                String target = URLDecoder.decode(rawQuery.substring(rawQuery.indexOf("next=") + 5), StandardCharsets.UTF_8);
                ex.getResponseHeaders().add("Location", target);
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else if ("/safe".equals(path)) {
                // Benign same-origin redirect must NOT trigger Open Redirect
                ex.getResponseHeaders().add("Location", "/dashboard");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else if ("/blocked".equals(path)) {
                send(ex, 400, "text/plain", "Redirect target rejected");
            } else if ("/access.log".equals(path)) {
                send(ex, 200, "text/plain", "127.0.0.1 - - [28/Nov/2026] \"GET /login HTTP/1.1\" 200 512\n");
            } else if ("/package.json.bak".equals(path)) {
                send(ex, 200, "application/json", "{\"name\":\"portal\",\"version\":\"1.0.0\",\"dependencies\":{\"express\":\"4.18.2\"}}");
            } else {
                send(ex, 200, "text/html",
                        "<html><body><a href=\"/go?next=/home\">Go</a><a href=\"/safe?url=/home\">Safe</a><a href=\"/blocked?to=/home\">Blocked</a></body></html>");
            }
        });
        appOne.start();

        // Application 2: independent auth service with /sso/callback?returnUrl=
        appTwo = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        appTwo.setExecutor(Executors.newCachedThreadPool());
        int port2 = appTwo.getAddress().getPort();
        appTwo.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            String rawQuery = ex.getRequestURI().getRawQuery();
            if ("/sso/callback".equals(path) && rawQuery != null && rawQuery.contains("returnUrl=")) {
                String target = URLDecoder.decode(rawQuery.substring(rawQuery.indexOf("returnUrl=") + 10), StandardCharsets.UTF_8);
                ex.getResponseHeaders().add("Location", target);
                ex.sendResponseHeaders(307, -1);
                ex.close();
            } else {
                send(ex, 200, "text/html", "<html><body><a href=\"/sso/callback?returnUrl=/app\">Login</a></body></html>");
            }
        });
        appTwo.start();

        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        ScanEngine engine = new ServiceRegistry().getScanEngine();

        ScanResult r1 = engine.scan("http://127.0.0.1:" + port1 + "/", policy, ScanObserver.none(), () -> false);
        List<Finding> redirects1 = r1.getFindings().stream().filter(f -> "VULNSCOPE-REDIRECT-001".equals(f.getDefinitionId())).toList();
        assertEquals(1, redirects1.size());
        assertEquals("Potential Open Redirect", redirects1.getFirst().getTitle());
        assertEquals(FindingStatus.POTENTIAL, redirects1.getFirst().getStatus());
        assertTrue(redirects1.getFirst().getEndpoint().contains("/go"));
        assertTrue(r1.getFindings().stream().anyMatch(f -> "VULNSCOPE-EXPOSED-001".equals(f.getDefinitionId()) && f.getEndpoint().endsWith("/access.log")));
        assertTrue(r1.getFindings().stream().anyMatch(f -> "VULNSCOPE-EXPOSED-001".equals(f.getDefinitionId()) && f.getEndpoint().endsWith("/package.json.bak")));

        ScanResult r2 = engine.scan("http://127.0.0.1:" + port2 + "/", policy, ScanObserver.none(), () -> false);
        List<Finding> redirects2 = r2.getFindings().stream().filter(f -> "VULNSCOPE-REDIRECT-001".equals(f.getDefinitionId())).toList();
        assertEquals(1, redirects2.size());
        assertEquals("returnUrl", redirects2.getFirst().getParameter());
    }

    @Test
    void openRedirectScannerRespectsBudgetAndCancellation() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        appOne = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        appOne.setExecutor(Executors.newCachedThreadPool());
        int port = appOne.getAddress().getPort();
        appOne.createContext("/", ex -> {
            hits.incrementAndGet();
            ex.getResponseHeaders().add("Location", OpenRedirectIndicatorScanner.CANARY_URL);
            ex.sendResponseHeaders(302, -1);
            ex.close();
        });
        appOne.start();

        HttpService http = new HttpService(2, 2, 2, 2_000_000, "VulnScope-Test");
        OpenRedirectIndicatorScanner scanner = new OpenRedirectIndicatorScanner(http);

        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setMaxRequests(1);
        policy.setRequestDelayMillis(0);
        ScanContext context = new ScanContext();
        context.setPolicy(policy);
        context.setTarget(new ScanTarget("http://127.0.0.1:" + port + "/"));
        Endpoint ep1 = new Endpoint(URI.create("http://127.0.0.1:" + port + "/a?next=/x"), "GET", 1, EndpointSource.LINK, null);
        ep1.setParameters(Set.of("next"));
        Endpoint ep2 = new Endpoint(URI.create("http://127.0.0.1:" + port + "/b?to=/y"), "GET", 1, EndpointSource.LINK, null);
        ep2.setParameters(Set.of("to"));
        context.setEndpoints(List.of(ep1, ep2));

        List<Finding> findings = scanner.scan(context);
        assertEquals(1, findings.size());
        assertEquals(1, hits.get());

        Thread.currentThread().interrupt();
        try {
            assertThrows(CancellationException.class, () -> scanner.scan(context));
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    void matchesVerifiedCveBoundariesAndIgnoresUnknownVersions() {
        JsonVulnerabilityRepository repo = new JsonVulnerabilityRepository();
        DetectionEngine engine = new DetectionEngine(List.of(new TechnologyVersionMatcher()));
        TechnologyVulnerabilityScanner scanner = new TechnologyVulnerabilityScanner(engine, repo);

        // Vulnerable: jQuery 3.4.1 (< 3.5.0), Express 4.18.2 (< 4.19.2 & < 4.20.0), Angular 1.8.2 (< 1.9.0)
        ScanContext vulnCtx = new ScanContext();
        vulnCtx.setTarget(new ScanTarget("https://app.example/"));
        vulnCtx.setTechnologies(List.of(
                new Technology("jQuery", "3.4.1", TechnologyType.FRAMEWORK, 90, "script"),
                new Technology("Express", "4.18.2", TechnologyType.FRAMEWORK, 90, "header"),
                new Technology("Angular", "1.8.2", TechnologyType.FRAMEWORK, 95, "script")
        ));
        List<Finding> matched = scanner.scan(vulnCtx);
        assertTrue(matched.stream().anyMatch(f -> "CVE-2020-11022".equals(f.getDefinitionId())));
        assertFalse(matched.stream().anyMatch(f -> "CVE-2019-11358".equals(f.getDefinitionId())));
        assertTrue(matched.stream().anyMatch(f -> "CVE-2024-29041".equals(f.getDefinitionId())));
        assertTrue(matched.stream().anyMatch(f -> "CVE-2024-43796".equals(f.getDefinitionId())));
        assertTrue(matched.stream().anyMatch(f -> "CVE-2023-26116".equals(f.getDefinitionId())));

        // Fixed boundaries & unknown versions must produce zero CVE matches
        ScanContext safeCtx = new ScanContext();
        safeCtx.setTarget(new ScanTarget("https://app.example/"));
        safeCtx.setTechnologies(List.of(
                new Technology("jQuery", "3.5.0", TechnologyType.FRAMEWORK, 90, "script"),
                new Technology("Express", "4.20.0", TechnologyType.FRAMEWORK, 90, "header"),
                new Technology("Angular", "16.0.0", TechnologyType.FRAMEWORK, 95, "ng-version"),
                new Technology("jQuery", null, TechnologyType.FRAMEWORK, 90, "script"),
                new Technology("Express", "", TechnologyType.FRAMEWORK, 90, "header")
        ));
        assertTrue(scanner.scan(safeCtx).isEmpty());
    }

    private void send(com.sun.net.httpserver.HttpExchange ex, int status, String contentType, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", contentType);
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = ex.getResponseBody()) { out.write(bytes); }
    }
}
