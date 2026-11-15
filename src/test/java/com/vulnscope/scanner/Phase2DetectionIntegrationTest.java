package com.vulnscope.scanner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import com.vulnscope.model.Finding;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.ScanResult;
import com.vulnscope.model.ScanStatus;
import com.vulnscope.model.Severity;
import com.vulnscope.service.ScanEngine;
import com.vulnscope.service.ScanObserver;
import com.vulnscope.service.ServiceRegistry;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class Phase2DetectionIntegrationTest {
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
    void detectsCorsDbErrorSensitiveEndpointsAndReflectedCanaryWhileIgnoringSpaFallback() throws Exception {
        String spaRoot = "<!doctype html><html><head><title>SPA</title></head><body><app-root ng-version=\"16.0.0\"></app-root>"
                + "<a href=\"/search?q=hello\">Search</a>"
                + "<a href=\"/plain?q=hello\">Plain</a>"
                + "<a href=\"/static\">Static</a>"
                + "<a href=\"/api/err\">Err</a>"
                + "<a href=\"/normal-err\">NormalErr</a>"
                + "</body></html>";

        server.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            String query = ex.getRequestURI().getRawQuery();
            if ("/metrics".equals(path)) {
                send(ex, 200, "text/plain", "# HELP http_requests_total Total requests\n# TYPE http_requests_total counter\n", false);
            } else if ("/.env".equals(path) || "/swagger.json".equals(path) || "/openapi.json".equals(path) || "/api-docs".equals(path)) {
                // Simulate Angular/SPA catch-all returning root HTML with 200 OK
                send(ex, 200, "text/html", spaRoot, false);
            } else if ("/search".equals(path)) {
                String q = query != null && query.contains("=") ? query.substring(query.indexOf('=') + 1) : "";
                send(ex, 200, "text/html", "<html><body>Results for: " + q + "</body></html>", false);
            } else if ("/plain".equals(path)) {
                String q = query != null && query.contains("=") ? query.substring(query.indexOf('=') + 1) : "";
                String escaped = q.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
                send(ex, 200, "text/html", "<html><body>Safe: " + escaped + "</body></html>", false);
            } else if ("/static".equals(path)) {
                send(ex, 200, "text/html", "<html><body>Static page without reflection</body></html>", false);
            } else if ("/api/err".equals(path)) {
                ex.getResponseHeaders().add("Access-Control-Allow-Origin", "*");
                ex.getResponseHeaders().add("Access-Control-Allow-Credentials", "true");
                send(ex, 500, "text/plain", "SequelizeDatabaseError: SQLITE_ERROR: near \"'\": syntax error", false);
            } else if ("/normal-err".equals(path)) {
                send(ex, 200, "text/html", "<html><body>An application error occurred while loading preferences.</body></html>", false);
            } else {
                ex.getResponseHeaders().add("Access-Control-Allow-Origin", "*");
                send(ex, 200, "text/html", spaRoot, false);
            }
        });
        server.start();

        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanResult result = engine.scan("http://127.0.0.1:" + port + "/", policy, ScanObserver.none(), () -> false);

        assertEquals(ScanStatus.COMPLETE, result.getStatus());
        List<Finding> findings = result.getFindings();

        // 1. CORS wildcard: LOW on root, MEDIUM when paired with credentials on /api/err
        assertTrue(findings.stream().anyMatch(f -> "VULNSCOPE-CORS-001".equals(f.getDefinitionId()) && f.getSeverity() == Severity.LOW));
        assertTrue(findings.stream().anyMatch(f -> "VULNSCOPE-CORS-001".equals(f.getDefinitionId()) && f.getSeverity() == Severity.MEDIUM));
        assertFalse(findings.stream().anyMatch(f -> "VULNSCOPE-CORS-001".equals(f.getDefinitionId())
                && (f.getSeverity() == Severity.HIGH || f.getSeverity() == Severity.CRITICAL)));

        // 2. Database error disclosure matched on SQLITE_ERROR/SequelizeDatabaseError, not on generic "application error"
        assertTrue(findings.stream().anyMatch(f -> "VULNSCOPE-ERROR-002".equals(f.getDefinitionId())));
        assertFalse(findings.stream().anyMatch(f -> f.getEndpoint() != null && f.getEndpoint().endsWith("/normal-err")
                && "VULNSCOPE-ERROR-002".equals(f.getDefinitionId())));

        // 3. Sensitive endpoint: /metrics detected, SPA fallback /.env & /swagger.json NOT falsely flagged
        assertTrue(findings.stream().anyMatch(f -> "VULNSCOPE-EXPOSED-001".equals(f.getDefinitionId()) && f.getEndpoint().endsWith("/metrics")));
        assertFalse(findings.stream().anyMatch(f -> "VULNSCOPE-EXPOSED-001".equals(f.getDefinitionId()) && f.getEndpoint().endsWith("/.env")));
        assertFalse(findings.stream().anyMatch(f -> "VULNSCOPE-EXPOSED-001".equals(f.getDefinitionId()) && f.getEndpoint().endsWith("/swagger.json")));

        // 4. Reflected input: Informational severity, context-accurate titles, no false positive on /static
        List<Finding> reflected = findings.stream().filter(f -> "VULNSCOPE-REFLECT-001".equals(f.getDefinitionId())).toList();
        assertFalse(reflected.isEmpty());
        assertTrue(reflected.stream().allMatch(f -> f.getSeverity() == Severity.INFO
                && ("Reflected Input Detected".equals(f.getTitle())
                || "Reflected Input in HTML Context (Encoded)".equals(f.getTitle()))));
        assertFalse(reflected.stream().anyMatch(f -> f.getEndpoint().endsWith("/static")));
    }

    private void send(com.sun.net.httpserver.HttpExchange ex, int status, String contentType, String body, boolean closeOnly) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", contentType);
        ex.sendResponseHeaders(status, bytes.length);
        if (!closeOnly) {
            try (OutputStream out = ex.getResponseBody()) { out.write(bytes); }
        } else {
            ex.close();
        }
    }
}
