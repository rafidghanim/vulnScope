package com.vulnscope.injection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.vulnscope.model.Finding;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.ScanResult;
import com.vulnscope.model.VerificationStatus;
import com.vulnscope.service.ScanEngine;
import com.vulnscope.service.ScanObserver;
import com.vulnscope.service.ServiceRegistry;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class BooleanSqlInjectionTest {
    private HttpServer server;

    @AfterEach
    void tearDown() {
        if (server != null) server.stop(0);
    }

    @Test
    void detectsAndVerifiesBooleanSqliWhileIgnoringParameterizedAndEchoedEdgeCases() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            String query = ex.getRequestURI().getRawQuery();
            String paramVal = extractParam(query, "category");
            String safeVal = extractParam(query, "q");

            if ("/".equals(path)) {
                send(ex, 200, "text/html",
                        "<html><body><a href='/catalog?category=laptops'>Laptops</a>"
                        + "<a href='/search?q=laptops'>Search</a></body></html>");
            } else if ("/catalog".equals(path)) {
                // Vulnerable boolean filter: tautologies return full catalog; non-matching/contradiction return empty
                if (paramVal.contains("' OR '1'='1") || paramVal.contains("' OR '2'='2")) {
                    send(ex, 200, "text/html",
                            "<html><body><div class='product'>Laptop Pro</div><div class='product'>Workstation</div>"
                            + "<div class='product'>Monitor 4K</div><div class='product'>Mechanical Keyboard</div></body></html>");
                } else {
                    send(ex, 200, "text/html", "<html><body><p>No products in category.</p></body></html>");
                }
            } else if ("/search".equals(path)) {
                // Parameterized search that echoes the query verbatim (false-positive edge case)
                String escaped = safeVal.replace("<", "&lt;").replace(">", "&gt;");
                send(ex, 200, "text/html",
                        "<html><body><h2>Results for: " + escaped + "</h2><p>0 items found.</p></body></html>");
            } else {
                send(ex, 404, "text/html", "Not found");
            }
        });
        server.start();
        int port = server.getAddress().getPort();

        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        policy.setMaxRequests(100);

        ScanResult result = engine.scan("http://127.0.0.1:" + port + "/", policy, ScanObserver.none(), () -> false);

        List<Finding> boolFindings = result.getFindings().stream()
                .filter(f -> "VULNSCOPE-SQLI-002".equals(f.getDefinitionId()))
                .toList();
        assertEquals(1, boolFindings.size(), "Expected exactly 1 boolean SQLi finding on /catalog");
        Finding f = boolFindings.getFirst();
        assertEquals("category", f.getParameter());
        assertEquals(VerificationStatus.VERIFIED, f.getVerificationStatus());
        assertTrue(f.getCwe().contains("CWE-89"));

        assertFalse(result.getFindings().stream()
                .anyMatch(item -> "q".equals(item.getParameter()) && "VULNSCOPE-SQLI-002".equals(item.getDefinitionId())),
                "Parameterized/echoed /search?q= must not trigger false-positive boolean SQLi");
    }

    @Test
    void rejectsAmbiguousNoiseAndMissingSecondTautologyInMatcher() {
        ResponseMatcher matcher = new ResponseMatcher();
        var base = resp(200, "<html><body>No match for vscBase9182</body></html>");
        var falseResp = resp(200, "<html><body>No match for vscBase9182' AND '1'='2</body></html>");
        var true1 = resp(200, "<html><body>" + "A".repeat(160) + "</body></html>");
        var true2Mismatch = resp(200, "<html><body>No match for vscBase9182' OR '2'='2</body></html>");

        var prelim = matcher.matchSqlBooleanDifferential(base, "vscBase9182",
                falseResp, "vscBase9182' AND '1'='2",
                true1, "vscBase9182' OR '1'='1", null, null);
        assertTrue(prelim.triggered());
        assertFalse(prelim.verified());

        var unconfirmed = matcher.matchSqlBooleanDifferential(base, "vscBase9182",
                falseResp, "vscBase9182' AND '1'='2",
                true1, "vscBase9182' OR '1'='1",
                true2Mismatch, "vscBase9182' OR '2'='2");
        assertFalse(unconfirmed.verified());
    }

    private static com.vulnscope.model.HttpResponseData resp(int status, String body) {
        var r = new com.vulnscope.model.HttpResponseData();
        r.setStatusCode(status);
        r.setBody(body);
        return r;
    }

    private static String extractParam(String query, String name) {
        if (query == null) return "";
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            String k = URLDecoder.decode(eq >= 0 ? pair.substring(0, eq) : pair, StandardCharsets.UTF_8);
            if (name.equals(k)) {
                return eq >= 0 ? URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8) : "";
            }
        }
        return "";
    }

    private static void send(HttpExchange ex, int status, String contentType, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", contentType + "; charset=utf-8");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }
}
