package com.vulnscope.injection;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.vulnscope.exception.ScanException;
import com.vulnscope.model.Endpoint;
import com.vulnscope.model.EndpointSource;
import com.vulnscope.model.Finding;
import com.vulnscope.model.FindingStatus;
import com.vulnscope.model.FormInfo;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.ScanTarget;
import com.vulnscope.model.Severity;
import com.vulnscope.model.VerificationStatus;
import com.vulnscope.scanner.ParameterInjectionScanner;
import com.vulnscope.service.HttpService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ParameterInjectionScannerTest {
    private HttpServer server;

    @AfterEach
    void tearDown() {
        if (server != null) server.stop(0);
    }

    @Test
    void detectsGetReflectionEncodingAndSstiDifferentialWhileRejectingFalsePositives() throws Exception {
        server = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            String q = queryValue(ex.getRequestURI().getRawQuery(), "q");
            if ("/reflect".equals(path)) {
                send(ex, 200, "text/html", "<html><body>Hi " + q + "</body></html>");
            } else if ("/encoded".equals(path)) {
                send(ex, 200, "text/html", "<html><body>Hi " + htmlEscape(q) + "</body></html>");
            } else if ("/ssti-get".equals(path)) {
                String out = "{{7*7}}".equals(q) ? "49" : ("{{7*191}}".equals(q) ? "1337" : htmlEscape(q));
                send(ex, 200, "text/html", "<html><body>Result: " + out + "</body></html>");
            } else if ("/ssti-single-hit".equals(path)) {
                String out = "{{7*7}}".equals(q) ? "49" : htmlEscape(q);
                send(ex, 200, "text/html", "<html><body>Result: " + out + "</body></html>");
            } else if ("/sqli-get".equals(path)) {
                String id = queryValue(ex.getRequestURI().getRawQuery(), "id");
                if ("1'".equals(id)) send(ex, 500, "text/plain", "SQLITE_ERROR: near \"'\": syntax error");
                else send(ex, 200, "application/json", "{\"ok\":true}");
            } else if ("/ssti-literal".equals(path)) {
                send(ex, 200, "text/html", "<html><body>Result: " + q + "</body></html>");
            } else if ("/ssti-baseline49".equals(path)) {
                send(ex, 200, "text/html", "<html><body>Items: 49 | Result: " + q + "</body></html>");
            } else {
                send(ex, 404, "text/plain", "not found");
            }
        });
        int port = server.getAddress().getPort();
        HttpService http = new HttpService(2, 2, 2, 100_000, "VulnScope-Test");
        ParameterInjectionScanner scanner = new ParameterInjectionScanner(http);

        ScanContext ctx = context(port, 60);
        ctx.setEndpoints(List.of(
                endpoint("http://127.0.0.1:" + port + "/reflect?q=a", Set.of("q")),
                endpoint("http://127.0.0.1:" + port + "/encoded?q=a", Set.of("q")),
                endpoint("http://127.0.0.1:" + port + "/ssti-get?q=a", Set.of("q")),
                endpoint("http://127.0.0.1:" + port + "/ssti-single-hit?q=a", Set.of("q")),
                endpoint("http://127.0.0.1:" + port + "/sqli-get?id=1", Set.of("id")),
                endpoint("http://127.0.0.1:" + port + "/ssti-literal?q=a", Set.of("q")),
                endpoint("http://127.0.0.1:" + port + "/ssti-baseline49?q=a", Set.of("q"))));

        List<Finding> findings = scanner.scan(ctx);

        Finding rawReflect = findings.stream()
                .filter(f -> f.getEndpoint().contains("/reflect") && "VULNSCOPE-REFLECT-001".equals(f.getDefinitionId()))
                .findFirst().orElseThrow();
        assertEquals("GET", rawReflect.getHttpMethod());
        assertEquals(VerificationStatus.POTENTIAL, rawReflect.getVerificationStatus());
        assertEquals("Reflected Input with Unencoded HTML Delimiters", rawReflect.getTitle());
        assertTrue(rawReflect.getCwe().contains("CWE-79"));

        Finding encReflect = findings.stream()
                .filter(f -> f.getEndpoint().contains("/encoded") && "VULNSCOPE-REFLECT-001".equals(f.getDefinitionId()))
                .findFirst().orElseThrow();
        assertEquals(VerificationStatus.POTENTIAL, encReflect.getVerificationStatus());
        assertEquals("Reflected Input in HTML Context (Encoded)", encReflect.getTitle());
        assertTrue(encReflect.getCwe().isEmpty());

        Finding verifiedSsti = findings.stream()
                .filter(f -> "VULNSCOPE-SSTI-001".equals(f.getDefinitionId()) && f.getEndpoint().contains("/ssti-get"))
                .findFirst().orElseThrow();
        assertEquals("GET", verifiedSsti.getHttpMethod());
        assertEquals(VerificationStatus.VERIFIED, verifiedSsti.getVerificationStatus());
        assertEquals(Severity.HIGH, verifiedSsti.getSeverity());
        assertEquals(FindingStatus.POTENTIAL, verifiedSsti.getStatus());

        Finding singleHitSsti = findings.stream()
                .filter(f -> "VULNSCOPE-SSTI-001".equals(f.getDefinitionId()) && f.getEndpoint().contains("/ssti-single-hit"))
                .findFirst().orElseThrow();
        assertEquals(VerificationStatus.POTENTIAL, singleHitSsti.getVerificationStatus());

        assertFalse(findings.stream().anyMatch(f -> "VULNSCOPE-SSTI-001".equals(f.getDefinitionId())
                && (f.getEndpoint().contains("/ssti-literal") || f.getEndpoint().contains("/ssti-baseline49"))));

        Finding sqli = findings.stream()
                .filter(f -> "VULNSCOPE-SQLI-001".equals(f.getDefinitionId()))
                .findFirst().orElseThrow();
        assertEquals(VerificationStatus.VERIFIED, sqli.getVerificationStatus());
        assertEquals("GET", sqli.getHttpMethod());
        assertEquals("id", sqli.getParameter());
    }

    @Test
    void enforcesSafePostOptInSensitiveFormFilterAndSupportsUrlEncodedAndMultipart() throws Exception {
        AtomicInteger postHits = new AtomicInteger();
        server = startServer(ex -> {
            String method = ex.getRequestMethod();
            String path = ex.getRequestURI().getPath();
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            if ("POST".equals(method)) {
                postHits.incrementAndGet();
                if ("/profile".equals(path)) {
                    Map<String, String> parsed = parseUrlEncoded(body);
                    // Preserve unrelated parameter check: role=guest must stay guest
                    if (!"guest".equals(parsed.get("role"))) {
                        send(ex, 400, "text/plain", "missing role");
                        return;
                    }
                    String bio = parsed.getOrDefault("bio", "");
                    String rendered = "${7*7}".equals(bio) ? "49" : ("${7*191}".equals(bio) ? "1337" : bio);
                    send(ex, 200, "text/html", "<html><body><div>" + rendered + "</div></body></html>");
                } else if ("/upload-meta".equals(path)) {
                    String rendered = body.contains("#{7*7}") ? "49" : (body.contains("#{7*191}") ? "1337" : "ok");
                    send(ex, 200, "text/html", "<html><body><p>" + rendered + "</p></body></html>");
                } else {
                    send(ex, 200, "text/plain", "ok");
                }
            } else {
                send(ex, 200, "text/html", "<html><body>ok</body></html>");
            }
        });
        int port = server.getAddress().getPort();
        HttpService http = new HttpService(2, 2, 2, 100_000, "VulnScope-Test");
        ParameterInjectionScanner scanner = new ParameterInjectionScanner(http);

        FormInfo safeForm = form("http://127.0.0.1:" + port + "/profile", "application/x-www-form-urlencoded",
                Map.of("role", "text", "bio", "textarea"), Map.of("role", "guest", "bio", "hello"));
        FormInfo multipartForm = form("http://127.0.0.1:" + port + "/upload-meta", "multipart/form-data",
                Map.of("note", "text"), Map.of("note", "init"));
        FormInfo unsupportedForm = form("http://127.0.0.1:" + port + "/raw", "text/plain",
                Map.of("data", "text"), Map.of("data", "1"));
        FormInfo sensitiveLoginForm = form("http://127.0.0.1:" + port + "/login", "application/x-www-form-urlencoded",
                Map.of("username", "text", "password", "password"), Map.of("username", "", "password", ""));

        // 1. Default policy: safePostVerificationEnabled=false -> zero POSTs, HttpService.executeSafePost throws
        ScanContext disabledCtx = context(port, 50);
        disabledCtx.setForms(List.of(safeForm, multipartForm, unsupportedForm, sensitiveLoginForm));
        assertTrue(scanner.scan(disabledCtx).isEmpty());
        assertEquals(0, postHits.get());
        assertThrows(ScanException.class, () -> http.executeSafePost(
                URI.create("http://127.0.0.1:" + port + "/profile"),
                "application/x-www-form-urlencoded", new byte[0], disabledCtx, Map.of()));
        assertThrows(ScanException.class, () -> http.execute(
                URI.create("http://127.0.0.1:" + port + "/profile"), "POST", ScanPolicy.safeDefaults()));

        // 2. Opt-in Safe POST enabled: /profile & /upload-meta tested, /raw (unsupported) & /login (sensitive) skipped
        ScanContext enabledCtx = context(port, 50);
        enabledCtx.getVerificationConfig().setSafePostVerificationEnabled(true);
        enabledCtx.setForms(List.of(safeForm, multipartForm, unsupportedForm, sensitiveLoginForm));
        List<Finding> findings = scanner.scan(enabledCtx);

        assertTrue(findings.stream().anyMatch(f -> f.getEndpoint().endsWith("/profile")
                && "POST".equals(f.getHttpMethod())
                && "VULNSCOPE-SSTI-001".equals(f.getDefinitionId())
                && "bio".equals(f.getParameter())
                && VerificationStatus.VERIFIED == f.getVerificationStatus()));
        assertTrue(findings.stream().anyMatch(f -> f.getEndpoint().endsWith("/profile")
                && "POST".equals(f.getHttpMethod())
                && "VULNSCOPE-REFLECT-001".equals(f.getDefinitionId())
                && "bio".equals(f.getParameter())));
        assertTrue(findings.stream().anyMatch(f -> f.getEndpoint().endsWith("/upload-meta")
                && "POST".equals(f.getHttpMethod())
                && "VULNSCOPE-SSTI-001".equals(f.getDefinitionId())));
        assertFalse(findings.stream().anyMatch(f -> f.getEndpoint().endsWith("/login")));
        assertFalse(findings.stream().anyMatch(f -> f.getEndpoint().endsWith("/raw")));
    }

    @Test
    void detectsMixedLiteralAndEvaluatedSstiSqliteOperationalErrorAndRoundRobinTargets() throws Exception {
        server = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            String rawQuery = ex.getRequestURI().getRawQuery();
            if ("/ssti-mixed".equals(path)) {
                String q = queryValue(rawQuery, "q");
                String rendered = q.contains("7*7") ? "49" : (q.contains("7*191") ? "1337" : htmlEscape(q));
                send(ex, 200, "text/html",
                        "<html><body><input name=\"q\" value=\"" + htmlEscape(q) + "\"><div class=\"out\">" + rendered + "</div></body></html>");
            } else if ("/sqli-sqlite".equals(path)) {
                String id = queryValue(rawQuery, "id");
                long quotes = id.chars().filter(c -> c == '\'').count();
                if (quotes % 2 == 1) {
                    send(ex, 500, "text/html", "<html><body>sqlite3.OperationalError: near \"'\": syntax error</body></html>");
                } else {
                    send(ex, 200, "text/html", "<html><body>Row: " + htmlEscape(id) + "</body></html>");
                }
            } else if ("/sqli-static-db".equals(path)) {
                send(ex, 500, "text/html", "<html><body>sqlite3.OperationalError: no such table: users</body></html>");
            } else {
                send(ex, 200, "text/html", "<html><body>OK " + htmlEscape(path) + "</body></html>");
            }
        });
        int port = server.getAddress().getPort();
        HttpService http = new HttpService(2, 2, 2, 100_000, "VulnScope-Test");
        ParameterInjectionScanner scanner = new ParameterInjectionScanner(http);

        ScanContext ctx = context(port, 200);
        // Put 12 query params on /many-params first, followed by /ssti-mixed, /sqli-sqlite, /sqli-static-db
        // Round-robin must visit distinct paths instead of exhausting MAX_TARGETS on /many-params alone.
        ctx.setEndpoints(List.of(
                endpoint("http://127.0.0.1:" + port + "/many-params?p1=1&p2=2&p3=3&p4=4&p5=5&p6=6&p7=7&p8=8&p9=9&p10=10&p11=11&p12=12",
                        Set.of("p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9", "p10", "p11", "p12")),
                endpoint("http://127.0.0.1:" + port + "/ssti-mixed?q=a", Set.of("q")),
                endpoint("http://127.0.0.1:" + port + "/sqli-sqlite?id=1", Set.of("id")),
                endpoint("http://127.0.0.1:" + port + "/sqli-static-db?id=1", Set.of("id"))));

        List<Finding> findings = scanner.scan(ctx);

        assertTrue(findings.stream().anyMatch(f -> f.getEndpoint().contains("/ssti-mixed")
                && "VULNSCOPE-SSTI-001".equals(f.getDefinitionId())
                && VerificationStatus.VERIFIED == f.getVerificationStatus()));
        assertTrue(findings.stream().anyMatch(f -> f.getEndpoint().contains("/sqli-sqlite")
                && "VULNSCOPE-SQLI-001".equals(f.getDefinitionId())
                && VerificationStatus.VERIFIED == f.getVerificationStatus()));
        assertFalse(findings.stream().anyMatch(f -> f.getEndpoint().contains("/sqli-static-db")
                && "VULNSCOPE-SQLI-001".equals(f.getDefinitionId())));
    }

    @Test
    void interleavedSchedulingPreventsStarvationHandlesFailuresRedirectsAndEnforcesScopeAndSmallBudgets() throws Exception {
        java.util.List<String> requestLog = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        server = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            String rawQuery = ex.getRequestURI().getRawQuery();
            requestLog.add(path + "?" + rawQuery);
            if ("/xss1".equals(path) || "/xss2".equals(path)) {
                send(ex, 200, "text/html", "<html><body>" + queryValue(rawQuery, "q") + "</body></html>");
            } else if ("/redir".equals(path)) {
                ex.getResponseHeaders().add("Location", "/other");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else if ("/err500".equals(path)) {
                send(ex, 500, "text/html", "<html><body>Internal Server Error</body></html>");
            } else if ("/ssti".equals(path)) {
                String name = queryValue(rawQuery, "name");
                String out = name.contains("7*7") ? "49" : (name.contains("7*191") ? "1337" : htmlEscape(name));
                send(ex, 200, "text/html", "<html><body><input value=\"" + htmlEscape(name) + "\"><div>" + out + "</div></body></html>");
            } else if ("/sqli-no-sig".equals(path)) {
                String id = queryValue(rawQuery, "id");
                if ("1'".equals(id)) {
                    send(ex, 500, "text/html", "<html><body>Unexpected server failure</body></html>");
                } else {
                    send(ex, 200, "text/html", "<html><body>Item " + htmlEscape(id) + "</body></html>");
                }
            } else {
                send(ex, 200, "text/html", "<html><body>ok</body></html>");
            }
        });
        int port = server.getAddress().getPort();
        HttpService http = new HttpService(2, 2, 2, 100_000, "VulnScope-Test");
        ParameterInjectionScanner scanner = new ParameterInjectionScanner(http);

        // 1. Tight budget (22 requests): 5 endpoints including XSS, redirect, 500 error, and SSTI
        ScanContext tightCtx = context(port, 22);
        tightCtx.setEndpoints(List.of(
                endpoint("http://127.0.0.1:" + port + "/xss1?q=a", Set.of("q")),
                endpoint("http://127.0.0.1:" + port + "/xss2?q=a", Set.of("q")),
                endpoint("http://127.0.0.1:" + port + "/redir?q=a", Set.of("q")),
                endpoint("http://127.0.0.1:" + port + "/err500?q=a", Set.of("q")),
                endpoint("http://127.0.0.1:" + port + "/ssti?name=guest", Set.of("name")),
                endpoint("https://evil.example/out-of-scope?q=a", Set.of("q"))));

        List<Finding> run1 = scanner.scan(tightCtx);
        assertTrue(tightCtx.getOutboundRequestCount() <= 22);
        assertTrue(run1.stream().anyMatch(f -> f.getEndpoint().contains("/ssti")
                && "VULNSCOPE-SSTI-001".equals(f.getDefinitionId())
                && VerificationStatus.VERIFIED == f.getVerificationStatus()));
        // Out-of-scope host must never be probed
        assertFalse(run1.stream().anyMatch(f -> f.getEndpoint().contains("evil.example")));
        // No duplicate baseline probes per target
        long sstiBaselines = requestLog.stream().filter(s -> s.startsWith("/ssti?") && s.contains("vscBase9182")).count();
        assertEquals(1, sstiBaselines);

        // 2. Deterministic scheduling across repeated runs
        List<String> firstOrder = new java.util.ArrayList<>(requestLog);
        requestLog.clear();
        ScanContext tightCtx2 = context(port, 22);
        tightCtx2.setEndpoints(tightCtx.getEndpoints());
        scanner.scan(tightCtx2);
        assertEquals(firstOrder, requestLog);

        // 3. Small budget (maxRequests=5) terminates gracefully without exceeding cap
        ScanContext tinyCtx = context(port, 5);
        tinyCtx.setEndpoints(tightCtx.getEndpoints());
        scanner.scan(tinyCtx);
        assertTrue(tinyCtx.getOutboundRequestCount() <= 5);

        // 4. SQLi without recognized error signature: produces INCONCLUSIVE POTENTIAL finding, not silently negative
        ScanContext sqliCtx = context(port, 30);
        sqliCtx.setEndpoints(List.of(endpoint("http://127.0.0.1:" + port + "/sqli-no-sig?id=1", Set.of("id"))));
        List<Finding> sqliFindings = scanner.scan(sqliCtx);
        assertTrue(sqliFindings.stream().anyMatch(f -> "VULNSCOPE-SQLI-001".equals(f.getDefinitionId())
                && VerificationStatus.POTENTIAL == f.getVerificationStatus()));

        ResponseMatcher matcher = new ResponseMatcher();
        com.vulnscope.model.HttpResponseData ok = new com.vulnscope.model.HttpResponseData();
        ok.setStatusCode(200); ok.setBody("<html>ok</html>");
        com.vulnscope.model.HttpResponseData err500 = new com.vulnscope.model.HttpResponseData();
        err500.setStatusCode(500); err500.setBody("<html>Unexpected server failure</html>");
        assertEquals(ResponseMatcher.SqlOutcome.NOT_TESTED, matcher.matchSqlQuoteBalance(ok, null, null).outcome());
        assertEquals(ResponseMatcher.SqlOutcome.INCONCLUSIVE, matcher.matchSqlQuoteBalance(ok, err500, ok).outcome());
        assertEquals(ResponseMatcher.SqlOutcome.NEGATIVE, matcher.matchSqlQuoteBalance(ok, ok, ok).outcome());
    }

    @Test
    void enforcesRequestBudgetAndCancellation() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        server = startServer(ex -> {
            hits.incrementAndGet();
            send(ex, 200, "text/html", "<html><body>ok</body></html>");
        });
        int port = server.getAddress().getPort();
        HttpService http = new HttpService(2, 2, 2, 100_000, "VulnScope-Test");
        ParameterInjectionScanner scanner = new ParameterInjectionScanner(http);

        ScanContext budgetCtx = context(port, 1);
        budgetCtx.setEndpoints(List.of(endpoint("http://127.0.0.1:" + port + "/a?q=1&b=2", Set.of("q", "b"))));
        scanner.scan(budgetCtx);
        assertEquals(1, hits.get());

        Thread.currentThread().interrupt();
        try {
            assertThrows(CancellationException.class, () -> scanner.scan(budgetCtx));
        } finally {
            Thread.interrupted();
        }
    }

    private static HttpServer startServer(com.sun.net.httpserver.HttpHandler handler) throws IOException {
        HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        srv.setExecutor(Executors.newCachedThreadPool());
        srv.createContext("/", handler);
        srv.start();
        return srv;
    }

    private static ScanContext context(int port, int maxRequests) {
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        policy.setMaxRequests(maxRequests);
        ScanContext ctx = new ScanContext();
        ctx.setPolicy(policy);
        ctx.setTarget(new ScanTarget("http://127.0.0.1:" + port + "/"));
        return ctx;
    }

    private static Endpoint endpoint(String url, Set<String> params) {
        Endpoint ep = new Endpoint(URI.create(url), "GET", 1, EndpointSource.LINK, null);
        ep.setParameters(params);
        return ep;
    }

    private static FormInfo form(String action, String enctype, Map<String, String> inputs, Map<String, String> defaults) {
        FormInfo f = new FormInfo();
        f.setAction(URI.create(action));
        f.setMethod("POST");
        f.setEnctype(enctype);
        f.setInputs(inputs);
        f.setDefaultValues(defaults);
        return f;
    }

    private static String queryValue(String rawQuery, String key) {
        if (rawQuery == null || rawQuery.isBlank()) return "";
        for (String pair : rawQuery.split("&")) {
            int eq = pair.indexOf('=');
            String k = eq >= 0 ? pair.substring(0, eq) : pair;
            if (key.equals(k)) {
                return eq >= 0 ? URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8) : "";
            }
        }
        return "";
    }

    private static Map<String, String> parseUrlEncoded(String body) {
        Map<String, String> map = new LinkedHashMap<>();
        if (body == null || body.isBlank()) return map;
        for (String pair : body.split("&")) {
            int eq = pair.indexOf('=');
            String k = URLDecoder.decode(eq >= 0 ? pair.substring(0, eq) : pair, StandardCharsets.UTF_8);
            String v = eq >= 0 ? URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8) : "";
            map.put(k, v);
        }
        return map;
    }

    private static String htmlEscape(String input) {
        return input.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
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
