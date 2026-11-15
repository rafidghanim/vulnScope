package com.vulnscope.scanner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import com.vulnscope.model.Finding;
import com.vulnscope.model.FindingStatus;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.ScanTarget;
import com.vulnscope.model.Severity;
import com.vulnscope.model.VerificationStatus;
import com.vulnscope.service.HttpService;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class CorsSecurityScannerTest {
    private HttpServer server;

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void probesUntrustedOriginEvenWhenBaselineHasWildcardAndDistinguishesReflectionFromBrowserRejectedWildcard() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            String origin = ex.getRequestHeaders().getFirst("Origin");
            if ("/reflect-over-wildcard".equals(path)) {
                ex.getResponseHeaders().add("Access-Control-Allow-Origin", origin != null ? origin : "*");
                ex.getResponseHeaders().add("Access-Control-Allow-Credentials", "true");
            } else if ("/wildcard-creds-only".equals(path)) {
                ex.getResponseHeaders().add("Access-Control-Allow-Origin", "*");
                ex.getResponseHeaders().add("Access-Control-Allow-Credentials", "true");
            }
            byte[] bytes = "{\"ok\":true}".getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(bytes);
            }
        });
        server.start();
        int port = server.getAddress().getPort();

        HttpService http = new HttpService(2, 2, 2, 100_000, "VulnScope-Test");
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        policy.setMaxRequests(30);

        ScanContext ctx = new ScanContext();
        ctx.setPolicy(policy);
        ctx.setTarget(new ScanTarget("http://127.0.0.1:" + port + "/"));

        HttpResponseData r1 = http.execute(URI.create("http://127.0.0.1:" + port + "/reflect-over-wildcard"), "GET", ctx, Map.of());
        HttpResponseData r2 = http.execute(URI.create("http://127.0.0.1:" + port + "/wildcard-creds-only"), "GET", ctx, Map.of());
        ctx.setResponses(List.of(r1, r2));

        List<Finding> findings = new CorsSecurityScanner(http).scan(ctx);

        Finding reflected = findings.stream()
                .filter(f -> f.getEndpoint().contains("/reflect-over-wildcard") && "VULNSCOPE-CORS-002".equals(f.getDefinitionId()))
                .findFirst().orElseThrow();
        assertEquals(VerificationStatus.VERIFIED, reflected.getVerificationStatus());
        assertEquals(Severity.MEDIUM, reflected.getSeverity());
        assertFalse(findings.stream().anyMatch(f -> f.getEndpoint().contains("/reflect-over-wildcard")
                && "VULNSCOPE-CORS-001".equals(f.getDefinitionId())));

        Finding browserRejected = findings.stream()
                .filter(f -> f.getEndpoint().contains("/wildcard-creds-only") && "VULNSCOPE-CORS-001".equals(f.getDefinitionId()))
                .findFirst().orElseThrow();
        assertEquals(Severity.LOW, browserRejected.getSeverity());
        assertEquals(FindingStatus.INFORMATIONAL, browserRejected.getStatus());
        assertEquals("Wildcard CORS Paired with Allow-Credentials (Browser-Rejected)", browserRejected.getTitle());
        assertTrue(findings.stream().noneMatch(f -> f.getEndpoint().contains("/wildcard-creds-only")
                && "VULNSCOPE-CORS-002".equals(f.getDefinitionId())));
    }
}
