package com.vulnscope.scanner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import com.vulnscope.model.Endpoint;
import com.vulnscope.model.EndpointSource;
import com.vulnscope.model.Finding;
import com.vulnscope.model.FindingStatus;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.ScanResult;
import com.vulnscope.model.Severity;
import com.vulnscope.service.ScanEngine;
import com.vulnscope.service.ScanObserver;
import com.vulnscope.service.ServiceRegistry;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class DemoExecutionGapIntegrationTest {
    private HttpServer server;
    private int port;

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        port = server.getAddress().getPort();
    }

    @AfterEach
    void stopServer() {
        if (server != null) server.stop(0);
    }

    @Test
    void detectsDynamicCorsNodeStackTraceDirectoryListingAndSpaHashRoutes() throws Exception {
        String spaRoot = "<!doctype html><html><head><title>SPA</title></head><body><app-root ng-version=\"16.0.0\"></app-root>"
                + "<a href=\"/#/track-result?id=123\">Track 1</a>"
                + "<a href=\"/#/track-result?id=456\">Track 2</a>"
                + "<a href=\"/#/administration\">Admin</a>"
                + "<a href=\"/api/reflect-nocreds\">CORS NoCreds</a>"
                + "<a href=\"/api/reflect-creds\">CORS Creds</a>"
                + "<a href=\"/api/node-err\">NodeErr</a>"
                + "<a href=\"/generic-err\">GenericErr</a>"
                + "</body></html>";

        List<String> rawRequestUris = new CopyOnWriteArrayList<>();

        server.createContext("/", ex -> {
            rawRequestUris.add(ex.getRequestURI().toString());
            String path = ex.getRequestURI().getPath();
            String origin = ex.getRequestHeaders().getFirst("Origin");

            if ("/api/reflect-nocreds".equals(path)) {
                if (origin != null) ex.getResponseHeaders().add("Access-Control-Allow-Origin", origin);
                send(ex, 200, "application/json", "{\"ok\":true}");
            } else if ("/api/reflect-creds".equals(path)) {
                if (origin != null) {
                    ex.getResponseHeaders().add("Access-Control-Allow-Origin", origin);
                    ex.getResponseHeaders().add("Access-Control-Allow-Credentials", "true");
                }
                assertFalse(ex.getRequestHeaders().containsKey("Cookie"));
                assertFalse(ex.getRequestHeaders().containsKey("Authorization"));
                send(ex, 200, "application/json", "{\"user\":\"demo\"}");
            } else if ("/api/node-err".equals(path)) {
                send(ex, 500, "text/plain",
                        "TypeError: Cannot read properties of undefined\n    at Layer.handle (/app/node_modules/express/lib/router/layer.js:95:5)");
            } else if ("/generic-err".equals(path)) {
                send(ex, 200, "text/html", "<html><body>TypeError occurred: please retry later.</body></html>");
            } else if ("/ftp".equals(path)) {
                send(ex, 200, "text/html",
                        "<html><head><title>Index of /ftp</title></head><body><h1>Index of /ftp</h1><pre><a href=\"../\">../</a>\n<a href=\"/ftp/legal.md\">legal.md</a></pre></body></html>");
            } else if ("/files".equals(path) || "/backup".equals(path) || "/uploads".equals(path)) {
                // SPA fallback 200 OK HTML must NOT trigger directory listing
                send(ex, 200, "text/html", spaRoot);
            } else {
                send(ex, 200, "text/html", spaRoot);
            }
        });
        server.start();

        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanResult result = engine.scan("http://127.0.0.1:" + port + "/", policy, ScanObserver.none(), () -> false);

        List<Finding> findings = result.getFindings();

        // 1. Dynamic CORS reflection: INFORMATIONAL/LOW without creds, POTENTIAL/MEDIUM with creds
        assertTrue(findings.stream().anyMatch(f -> "VULNSCOPE-CORS-002".equals(f.getDefinitionId())
                && f.getEndpoint().endsWith("/api/reflect-nocreds")
                && f.getSeverity() == Severity.LOW && f.getStatus() == FindingStatus.INFORMATIONAL));
        assertTrue(findings.stream().anyMatch(f -> "VULNSCOPE-CORS-002".equals(f.getDefinitionId())
                && f.getEndpoint().endsWith("/api/reflect-creds")
                && f.getSeverity() == Severity.MEDIUM && f.getStatus() == FindingStatus.POTENTIAL));

        // 2. Node.js stack trace detected on /api/node-err, NOT on generic /generic-err
        assertTrue(findings.stream().anyMatch(f -> "VULNSCOPE-ERROR-001".equals(f.getDefinitionId())));
        assertFalse(findings.stream().anyMatch(f -> "VULNSCOPE-ERROR-001".equals(f.getDefinitionId())
                && f.getEndpoint() != null && f.getEndpoint().endsWith("/generic-err")));

        // 3. Directory listing detected on /ftp, NOT on SPA fallback /files, /backup, /uploads
        assertTrue(findings.stream().anyMatch(f -> "VULNSCOPE-DIR-001".equals(f.getDefinitionId()) && f.getEndpoint().endsWith("/ftp")));
        assertFalse(findings.stream().anyMatch(f -> "VULNSCOPE-DIR-001".equals(f.getDefinitionId()) && f.getEndpoint().endsWith("/files")));

        // 4. Angular hash routes discovered & deduplicated without sending fragments over HTTP
        List<Endpoint> spaRoutes = result.getEndpoints().stream()
                .filter(e -> e.getSource() == EndpointSource.SPA_ROUTE).toList();
        assertEquals(2, spaRoutes.size());
        assertTrue(spaRoutes.stream().anyMatch(e -> "/track-result?id=123".equals(e.getUri().getFragment())
                && e.getParameters().contains("id") && e.getStatusCode() == 0));
        assertTrue(spaRoutes.stream().anyMatch(e -> "/administration".equals(e.getUri().getFragment())));
        assertTrue(rawRequestUris.stream().noneMatch(u -> u.contains("#")));
    }

    private void send(com.sun.net.httpserver.HttpExchange ex, int status, String contentType, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", contentType);
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = ex.getResponseBody()) { out.write(bytes); }
    }
}
