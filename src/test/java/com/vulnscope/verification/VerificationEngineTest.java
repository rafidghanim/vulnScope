package com.vulnscope.verification;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.vulnscope.model.Finding;
import com.vulnscope.model.FindingStatus;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.ScanResult;
import com.vulnscope.model.ScanTarget;
import com.vulnscope.model.Severity;
import com.vulnscope.model.VerificationConfig;
import com.vulnscope.model.VerificationStatus;
import com.vulnscope.model.VulnerabilityCategory;
import com.vulnscope.service.HttpService;
import com.vulnscope.service.ScanEngine;
import com.vulnscope.service.ScanObserver;
import com.vulnscope.service.ServiceRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class VerificationEngineTest {
    private HttpServer server;

    @AfterEach
    void tearDown() {
        if (server != null) server.stop(0);
    }

    @Test
    void verifiesOpenRedirectWithoutFollowingAndRejectsSameOriginOrIncompleteFailure() throws Exception {
        AtomicBoolean canaryHostHit = new AtomicBoolean(false);
        server = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            String q = ex.getRequestURI().getRawQuery();
            if ("/open".equals(path)) {
                String target = queryValue(q, "next");
                ex.getResponseHeaders().add("Location", target);
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else if ("/safe".equals(path)) {
                ex.getResponseHeaders().add("Location", "/local-dashboard");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else if ("/broken".equals(path)) {
                // Simulate abrupt connection close / incomplete response before headers
                ex.close();
            } else {
                canaryHostHit.set(true);
                send(ex, 200, "text/plain", "ok");
            }
        });
        int port = server.getAddress().getPort();
        HttpService http = new HttpService(2, 2, 2, 100_000, "VulnScope-Test");
        VerificationEngine engine = new VerificationEngine(List.of(new OpenRedirectVerifier(http)));

        Finding open = finding("VULNSCOPE-REDIRECT-001", "http://127.0.0.1:" + port + "/open?next=/home", "next", List.of("CWE-601"));
        Finding safe = finding("VULNSCOPE-REDIRECT-001", "http://127.0.0.1:" + port + "/safe?next=/home", "next", List.of("CWE-601"));
        Finding broken = finding("VULNSCOPE-REDIRECT-001", "http://127.0.0.1:" + port + "/broken?next=/home", "next", List.of("CWE-601"));

        ScanContext ctx = context(port, 20);
        engine.verify(List.of(open, safe, broken), ctx, () -> false);

        assertEquals(VerificationStatus.VERIFIED, open.getVerificationStatus());
        assertEquals(FindingStatus.POTENTIAL, open.getStatus());
        assertEquals(Severity.MEDIUM, open.getSeverity());
        assertFalse(canaryHostHit.get());

        assertEquals(VerificationStatus.NOT_REPRODUCIBLE, safe.getVerificationStatus());
        assertEquals(VerificationStatus.POTENTIAL, broken.getVerificationStatus());
    }

    @Test
    void verifiesReflectedXssContextsAndEncodingWithoutClaimingBrowserExecution() throws Exception {
        server = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            String val = queryValue(ex.getRequestURI().getRawQuery(), "q");
            if ("/raw-html".equals(path)) {
                send(ex, 200, "text/html", "<html><body>Result: " + val + "</body></html>");
            } else if ("/encoded-html".equals(path)) {
                send(ex, 200, "text/html", "<html><body>Result: " + htmlEscape(val) + "</body></html>");
            } else if ("/attr".equals(path)) {
                send(ex, 200, "text/html", "<html><body><input value=\"" + val + "\"></body></html>");
            } else if ("/attr-single".equals(path)) {
                send(ex, 200, "text/html", "<html><body><input value='" + val.replace("\"", "&quot;") + "'></body></html>");
            } else if ("/attr-unquoted".equals(path)) {
                send(ex, 200, "text/html", "<html><body><input value=" + val + "></body></html>");
            } else if ("/js".equals(path)) {
                send(ex, 200, "text/html", "<html><body><script>var x = \"" + val + "\";</script></body></html>");
            } else if ("/js-escaped".equals(path)) {
                String jsEsc = val.replace("\\", "\\\\").replace("\"", "\\\"").replace("<", "\\u003c").replace(">", "\\u003e");
                send(ex, 200, "text/html", "<html><body><script>var x = \"" + jsEsc + "\";</script></body></html>");
            } else if ("/js-exec".equals(path)) {
                send(ex, 200, "text/html", "<html><body><script>var x = " + val + ";</script></body></html>");
            } else if ("/url".equals(path)) {
                send(ex, 200, "text/html", "<html><body><a href=\"" + val + "\">Link</a></body></html>");
            } else if ("/url-safe".equals(path)) {
                send(ex, 200, "text/html", "<html><body><a href=\"https://example.org/?q=" + htmlEscape(val) + "\">Link</a></body></html>");
            } else if ("/json".equals(path)) {
                send(ex, 200, "application/json", "{\"q\":\"" + val.replace("\"", "\\\"") + "\"}");
            } else if ("/plain".equals(path)) {
                send(ex, 200, "text/plain", "Search: " + val);
            } else {
                send(ex, 200, "text/html", "<html><body>Static</body></html>");
            }
        });
        int port = server.getAddress().getPort();
        HttpService http = new HttpService(2, 2, 2, 100_000, "VulnScope-Test");
        VerificationEngine engine = new VerificationEngine(List.of(new ReflectedXssVerifier(http)));

        Finding rawHtml = finding("VULNSCOPE-REFLECT-001", "http://127.0.0.1:" + port + "/raw-html?q=a", "q", List.of("CWE-79"));
        rawHtml.setSeverity(Severity.INFO);
        rawHtml.setStatus(FindingStatus.INFORMATIONAL);
        rawHtml.setHttpMethod("GET");
        Finding encodedHtml = finding("VULNSCOPE-REFLECT-001", "http://127.0.0.1:" + port + "/encoded-html?q=a", "q", List.of("CWE-79"));
        Finding attr = finding("VULNSCOPE-REFLECT-001", "http://127.0.0.1:" + port + "/attr?q=a", "q", List.of("CWE-79"));
        Finding attrSingle = finding("VULNSCOPE-REFLECT-001", "http://127.0.0.1:" + port + "/attr-single?q=a", "q", List.of("CWE-79"));
        Finding attrUnquoted = finding("VULNSCOPE-REFLECT-001", "http://127.0.0.1:" + port + "/attr-unquoted?q=a", "q", List.of("CWE-79"));
        Finding js = finding("VULNSCOPE-REFLECT-001", "http://127.0.0.1:" + port + "/js?q=a", "q", List.of("CWE-79"));
        Finding jsEscaped = finding("VULNSCOPE-REFLECT-001", "http://127.0.0.1:" + port + "/js-escaped?q=a", "q", List.of("CWE-79"));
        Finding jsExec = finding("VULNSCOPE-REFLECT-001", "http://127.0.0.1:" + port + "/js-exec?q=a", "q", List.of("CWE-79"));
        Finding url = finding("VULNSCOPE-REFLECT-001", "http://127.0.0.1:" + port + "/url?q=a", "q", List.of("CWE-79"));
        Finding urlSafe = finding("VULNSCOPE-REFLECT-001", "http://127.0.0.1:" + port + "/url-safe?q=a", "q", List.of("CWE-79"));
        Finding json = finding("VULNSCOPE-REFLECT-001", "http://127.0.0.1:" + port + "/json?q=a", "q", List.of("CWE-79"));
        Finding plain = finding("VULNSCOPE-REFLECT-001", "http://127.0.0.1:" + port + "/plain?q=a", "q", List.of("CWE-79"));
        Finding missing = finding("VULNSCOPE-REFLECT-001", "http://127.0.0.1:" + port + "/none?q=a", "q", List.of("CWE-79"));

        engine.verify(List.of(rawHtml, encodedHtml, attr, attrSingle, attrUnquoted, js, jsEscaped, jsExec, url, urlSafe, json, plain, missing),
                context(port, 60), () -> false);

        assertEquals(VerificationStatus.POTENTIAL, rawHtml.getVerificationStatus());
        assertEquals("Reflected Input with Unencoded HTML Delimiters", rawHtml.getTitle());
        assertEquals("HTML_TEXT", rawHtml.getReflectionContext());
        assertEquals(Severity.INFO, rawHtml.getSeverity());
        assertEquals(FindingStatus.INFORMATIONAL, rawHtml.getStatus());
        assertTrue(rawHtml.getCwe().contains("CWE-79"));
        assertTrue(rawHtml.getBrowserValidationStatus().contains("Not tested"));
        assertTrue(rawHtml.formatVerificationDetails().contains("Encoding Analysis:"));
        assertTrue(rawHtml.formatVerificationDetails().contains("Browser Execution Validation:"));

        assertEquals(VerificationStatus.POTENTIAL, encodedHtml.getVerificationStatus());
        assertEquals("Reflected Input in HTML Context (Encoded)", encodedHtml.getTitle());
        assertTrue(encodedHtml.getCwe().isEmpty());
        assertTrue(encodedHtml.getEncodingAnalysis().contains("Output encoding observed"));

        assertEquals(VerificationStatus.VERIFIED, attr.getVerificationStatus());
        assertEquals("Potential Reflected XSS (HTML Attribute)", attr.getTitle());
        assertEquals(VerificationStatus.VERIFIED, attrSingle.getVerificationStatus());
        assertEquals("Potential Reflected XSS (HTML Attribute)", attrSingle.getTitle());
        assertEquals(VerificationStatus.VERIFIED, attrUnquoted.getVerificationStatus());
        assertEquals("Potential Reflected XSS (HTML Attribute)", attrUnquoted.getTitle());

        assertEquals(VerificationStatus.VERIFIED, js.getVerificationStatus());
        assertEquals("Potential Reflected XSS (JavaScript Context)", js.getTitle());
        assertEquals(VerificationStatus.POTENTIAL, jsEscaped.getVerificationStatus());
        assertEquals("Reflected Input in HTML Context (Encoded)", jsEscaped.getTitle());
        assertEquals(VerificationStatus.VERIFIED, jsExec.getVerificationStatus());
        assertEquals("Potential Reflected XSS (JavaScript Context)", jsExec.getTitle());

        assertEquals(VerificationStatus.VERIFIED, url.getVerificationStatus());
        assertEquals("Potential Reflected XSS (URL Attribute)", url.getTitle());
        assertEquals(VerificationStatus.POTENTIAL, urlSafe.getVerificationStatus());
        assertEquals("Reflected Input in HTML Context (Encoded)", urlSafe.getTitle());

        assertEquals(VerificationStatus.POTENTIAL, json.getVerificationStatus());
        assertEquals("Reflected Input Detected", json.getTitle());
        assertTrue(json.getReflectionContext().startsWith("NON_HTML"));
        assertEquals(VerificationStatus.POTENTIAL, plain.getVerificationStatus());
        assertEquals("Reflected Input Detected", plain.getTitle());

        assertEquals(VerificationStatus.NOT_REPRODUCIBLE, missing.getVerificationStatus());
        assertEquals("Reflected Input Not Reproducible", missing.getTitle());

        // Missing or incomplete verification metadata must format cleanly without "null"
        Finding legacy = new Finding();
        legacy.setDefinitionId("VULNSCOPE-HEADER-001");
        assertEquals("", legacy.formatVerificationDetails());
    }

    @Test
    void distinguishesStaticDatabaseErrorFromSqlInjectionDifferential() throws Exception {
        server = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            String id = queryValue(ex.getRequestURI().getRawQuery(), "id");
            if ("/sqli".equals(path)) {
                if ("1'".equals(id)) {
                    send(ex, 500, "text/plain", "SQLITE_ERROR: near \"'\": syntax error");
                } else {
                    send(ex, 200, "application/json", "{\"item\":1}");
                }
            } else {
                send(ex, 500, "text/plain", "SQLITE_ERROR: static misconfiguration");
            }
        });
        int port = server.getAddress().getPort();
        HttpService http = new HttpService(2, 2, 2, 100_000, "VulnScope-Test");
        VerificationEngine engine = new VerificationEngine(List.of(new SqlInjectionVerifier(http)));

        Finding sqli = finding("VULNSCOPE-ERROR-002", "http://127.0.0.1:" + port + "/sqli?id=1", "id", List.of("CWE-89"));
        Finding staticDbErr = finding("VULNSCOPE-ERROR-002", "http://127.0.0.1:" + port + "/static?id=1", "id", List.of("CWE-89"));
        Finding noParam = finding("VULNSCOPE-ERROR-002", "http://127.0.0.1:" + port + "/static", null, List.of("CWE-89"));

        engine.verify(List.of(sqli, staticDbErr, noParam), context(port, 30), () -> false);

        assertEquals(VerificationStatus.VERIFIED, sqli.getVerificationStatus());
        assertEquals(VerificationStatus.POTENTIAL, staticDbErr.getVerificationStatus());
        assertEquals(VerificationStatus.POTENTIAL, noParam.getVerificationStatus());
    }

    @Test
    void verifiesPathTraversalSstiSsrfAndIdorOnlyWithExplicitSafeControls() throws Exception {
        Set<String> observedTokens = ConcurrentHashMap.newKeySet();
        server = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            String q = ex.getRequestURI().getRawQuery();
            if ("/download".equals(path)) {
                String file = queryValue(q, "file");
                if ("../canary.txt".equals(file)) send(ex, 200, "text/plain", "VSC_CANARY_OK");
                else send(ex, 404, "text/plain", "not found");
            } else if ("/tpl".equals(path)) {
                String name = queryValue(q, "name");
                if ("{{7*191}}".equals(name)) send(ex, 200, "text/html", "Hello 1337");
                else if ("{{7*193}}".equals(name)) send(ex, 200, "text/html", "Hello 1351");
                else send(ex, 200, "text/html", "Hello " + name);
            } else if ("/fetch".equals(path)) {
                String target = queryValue(q, "url");
                if (target.contains("vsc_token=")) {
                    observedTokens.add(target.substring(target.indexOf("vsc_token=") + 10));
                }
                send(ex, 200, "text/plain", "fetched");
            } else if ("/api/account/10".equals(path)) {
                String auth = ex.getRequestHeaders().getFirst("X-Test-Account");
                if ("userA".equals(auth) || "userB".equals(auth)) {
                    send(ex, 200, "application/json", "{\"owner\":\"USERA_CONTROLLED_MARKER\"}");
                } else {
                    send(ex, 401, "text/plain", "unauthorized");
                }
            } else {
                send(ex, 404, "text/plain", "none");
            }
        });
        int port = server.getAddress().getPort();
        HttpService http = new HttpService(2, 2, 2, 100_000, "VulnScope-Test");
        VerificationEngine engine = new VerificationEngine(List.of(
                new PathTraversalVerifier(http),
                new SstiVerifier(http),
                new SsrfVerifier(http),
                new IdorVerifier(http)));

        Finding trav = finding("VULNSCOPE-TRAVERSAL-001", "http://127.0.0.1:" + port + "/download?file=doc.txt", "file", List.of("CWE-22"));
        Finding ssti = finding("VULNSCOPE-SSTI-001", "http://127.0.0.1:" + port + "/tpl?name=guest", "name", List.of("CWE-1336"));
        Finding ssrf = finding("VULNSCOPE-SSRF-001", "http://127.0.0.1:" + port + "/fetch?url=x", "url", List.of("CWE-918"));
        Finding idor = finding("VULNSCOPE-IDOR-001", "http://127.0.0.1:" + port + "/api/account/10", null, List.of("CWE-639"));

        // First run WITHOUT provisioned SSRF callback, traversal canary, or dual auth context -> must stay POTENTIAL
        engine.verify(List.of(trav, ssti, ssrf, idor), context(port, 30), () -> false);
        assertEquals(VerificationStatus.POTENTIAL, trav.getVerificationStatus());
        assertEquals(VerificationStatus.VERIFIED, ssti.getVerificationStatus());
        assertEquals(VerificationStatus.POTENTIAL, ssrf.getVerificationStatus());
        assertEquals(VerificationStatus.POTENTIAL, idor.getVerificationStatus());

        // Second run WITH explicit safe canary, callback URI, and dual test accounts
        ScanContext configured = context(port, 30);
        VerificationConfig cfg = configured.getVerificationConfig();
        cfg.setPathTraversalCanaryPath("../canary.txt");
        cfg.setPathTraversalCanaryToken("VSC_CANARY_OK");
        cfg.setSsrfCallbackUri(URI.create("http://127.0.0.1:" + port + "/callback"));
        cfg.setSsrfCallbackVerifier(observedTokens::contains);
        cfg.setPrimaryAuthHeaders(Map.of("X-Test-Account", "userA"));
        cfg.setSecondaryAuthHeaders(Map.of("X-Test-Account", "userB"));
        cfg.setControlledObjectMarker("USERA_CONTROLLED_MARKER");

        engine.verify(List.of(trav, ssrf, idor), configured, () -> false);
        assertEquals(VerificationStatus.VERIFIED, trav.getVerificationStatus());
        assertEquals(VerificationStatus.VERIFIED, ssrf.getVerificationStatus());
        assertEquals(VerificationStatus.VERIFIED, idor.getVerificationStatus());
    }

    @Test
    void handlesGetFormDiscoveryAndNegativeSstiAndOrdinaryErrorCases() throws Exception {
        server = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            String q = ex.getRequestURI().getRawQuery();
            if ("/".equals(path)) {
                String term = queryValue(q, "q");
                if (term.isEmpty()) {
                    send(ex, 200, "text/html", "<html><body><form method=\"GET\"><input name=\"q\"></form></body></html>");
                } else {
                    send(ex, 200, "text/html", "<html><body><form method=\"GET\"><input name=\"q\"></form><div>" + term + "</div></body></html>");
                }
            } else if ("/literal-ssti".equals(path)) {
                send(ex, 200, "text/html", "<html><body>Echo: " + htmlEscape(queryValue(q, "name")) + "</body></html>");
            } else if ("/baseline-1337".equals(path)) {
                send(ex, 200, "text/html", "<html><body>Port 1337 already in baseline: " + queryValue(q, "name") + "</body></html>");
            } else {
                send(ex, 500, "text/plain", "Internal error unrelated to SQL or templates");
            }
        });
        int port = server.getAddress().getPort();

        // End-to-end GET form discovery + reflection verification
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        ScanResult res = new ServiceRegistry().getScanEngine()
                .scan("http://127.0.0.1:" + port + "/", policy, ScanObserver.none(), () -> false);
        Finding reflected = res.getFindings().stream()
                .filter(f -> "VULNSCOPE-REFLECT-001".equals(f.getDefinitionId()))
                .findFirst()
                .orElseThrow();
        assertEquals("q", reflected.getParameter());
        assertEquals(VerificationStatus.POTENTIAL, reflected.getVerificationStatus());

        // Negative SSTI: literal echo & baseline collision & ordinary 500 error
        HttpService http = new HttpService(2, 2, 2, 100_000, "VulnScope-Test");
        VerificationEngine verifier = new VerificationEngine(List.of(new SstiVerifier(http)));
        Finding literal = finding("VULNSCOPE-SSTI-001", "http://127.0.0.1:" + port + "/literal-ssti?name=a", "name", List.of("CWE-1336"));
        Finding baselineMatch = finding("VULNSCOPE-SSTI-001", "http://127.0.0.1:" + port + "/baseline-1337?name=a", "name", List.of("CWE-1336"));
        Finding ordinaryErr = finding("VULNSCOPE-SSTI-001", "http://127.0.0.1:" + port + "/err?name=a", "name", List.of("CWE-1336"));

        verifier.verify(List.of(literal, baselineMatch, ordinaryErr), context(port, 30), () -> false);
        assertEquals(VerificationStatus.NOT_REPRODUCIBLE, literal.getVerificationStatus());
        assertEquals(VerificationStatus.POTENTIAL, baselineMatch.getVerificationStatus());
        assertEquals(VerificationStatus.NOT_REPRODUCIBLE, ordinaryErr.getVerificationStatus());
    }

    @Test
    void enforcesBudgetCancellationAndEndToEndScanEngineVerification() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        server = startServer(ex -> {
            hits.incrementAndGet();
            String path = ex.getRequestURI().getPath();
            String q = ex.getRequestURI().getRawQuery();
            if ("/go".equals(path)) {
                ex.getResponseHeaders().add("Location", queryValue(q, "next"));
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else {
                send(ex, 200, "text/html", "<html><body><a href=\"/go?next=/home\">Go</a></body></html>");
            }
        });
        int port = server.getAddress().getPort();
        HttpService http = new HttpService(2, 2, 2, 100_000, "VulnScope-Test");

        // Budget enforcement: maxRequests = 1 allows only 1 probe before stopping safely
        VerificationEngine verifierEngine = new VerificationEngine(List.of(new OpenRedirectVerifier(http)));
        Finding f1 = finding("VULNSCOPE-REDIRECT-001", "http://127.0.0.1:" + port + "/go?next=/home", "next", List.of("CWE-601"));
        verifierEngine.verify(List.of(f1), context(port, 1), () -> false);
        assertEquals(1, hits.get());
        assertNotEquals(VerificationStatus.VERIFIED, f1.getVerificationStatus());

        // Cancellation enforcement
        assertThrows(CancellationException.class, () -> verifierEngine.verify(List.of(f1), context(port, 10), () -> true));

        // End-to-end ScanEngine via ServiceRegistry
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        ScanEngine scanEngine = new ServiceRegistry().getScanEngine();
        ScanResult result = scanEngine.scan("http://127.0.0.1:" + port + "/", policy, ScanObserver.none(), () -> false);
        Finding redirect = result.getFindings().stream()
                .filter(f -> "VULNSCOPE-REDIRECT-001".equals(f.getDefinitionId()))
                .findFirst()
                .orElseThrow();
        assertEquals(VerificationStatus.VERIFIED, redirect.getVerificationStatus());
        assertEquals(FindingStatus.POTENTIAL, redirect.getStatus());
    }

    @Test
    void multiSinkReflectionPrefersStrongerSinkAndVerificationBudgetReserveWorks() throws Exception {
        server = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            String q = ex.getRequestURI().getRawQuery();
            String val = queryValue(q, "q");
            if ("/multi-unencoded-then-encoded".equals(path)) {
                send(ex, 200, "text/html",
                        "<html><body><p>Preview: " + val + "</p><input name=\"q\" value=\"" + htmlEscape(val) + "\"></body></html>");
            } else if ("/multi-encoded-then-attr".equals(path)) {
                send(ex, 200, "text/html",
                        "<html><body><p>" + htmlEscape(val) + "</p><div title=\"" + val + "\"></div></body></html>");
            } else {
                send(ex, 404, "text/plain", "not found");
            }
        });
        int port = server.getAddress().getPort();
        HttpService http = new HttpService(2, 2, 2, 100_000, "VulnScope-Test");
        VerificationEngine engine = new VerificationEngine(List.of(new ReflectedXssVerifier(http)));

        Finding htmlThenEncoded = finding("VULNSCOPE-REFLECT-001", "http://127.0.0.1:" + port + "/multi-unencoded-then-encoded?q=a", "q", List.of("CWE-79"));
        Finding encodedThenAttr = finding("VULNSCOPE-REFLECT-001", "http://127.0.0.1:" + port + "/multi-encoded-then-attr?q=a", "q", List.of("CWE-79"));

        engine.verify(List.of(htmlThenEncoded, encodedThenAttr), context(port, 40), () -> false);

        assertEquals(VerificationStatus.POTENTIAL, htmlThenEncoded.getVerificationStatus());
        assertEquals("Reflected Input with Unencoded HTML Delimiters", htmlThenEncoded.getTitle());
        assertEquals("HTML_TEXT", htmlThenEncoded.getReflectionContext());
        assertTrue(htmlThenEncoded.getCwe().contains("CWE-79"));

        assertEquals(VerificationStatus.VERIFIED, encodedThenAttr.getVerificationStatus());
        assertEquals("Potential Reflected XSS (HTML Attribute)", encodedThenAttr.getTitle());
        assertEquals("HTML_ATTRIBUTE", encodedThenAttr.getReflectionContext());
        assertTrue(encodedThenAttr.getCwe().contains("CWE-79"));

        // Verify ScanContext verification budget reserve
        ScanContext reserved = context(port, 100);
        reserved.reserveVerificationBudget();
        assertEquals(15, reserved.getVerificationReserve());
        int grantedDiscovery = 0;
        while (reserved.tryConsumeRequestBudget()) {
            grantedDiscovery++;
        }
        assertEquals(85, grantedDiscovery);
        reserved.releaseVerificationBudget();
        assertEquals(0, reserved.getVerificationReserve());
        int grantedVerification = 0;
        while (reserved.tryConsumeRequestBudget()) {
            grantedVerification++;
        }
        assertEquals(15, grantedVerification);
        assertEquals(100, reserved.getOutboundRequestCount());

        ScanContext tiny = context(port, 10);
        tiny.reserveVerificationBudget();
        assertEquals(0, tiny.getVerificationReserve());
    }

    @Test
    void prioritizesHigherSeverityCandidatesOnVerificationBudgetOverflowAndReportsSkipped() throws Exception {
        server = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            String q = ex.getRequestURI().getRawQuery();
            if ("/go".equals(path)) {
                ex.getResponseHeaders().add("Location", queryValue(q, "next"));
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else {
                send(ex, 200, "text/html", "<html><body>" + queryValue(q, "q") + "</body></html>");
            }
        });
        int port = server.getAddress().getPort();
        HttpService http = new HttpService(2, 2, 2, 100_000, "VulnScope-Test");
        VerificationEngine engine = new VerificationEngine(List.of(
                new OpenRedirectVerifier(http),
                new ReflectedXssVerifier(http)));

        Finding lowInfoReflect = finding("VULNSCOPE-REFLECT-001", "http://127.0.0.1:" + port + "/reflect?q=a", "q", List.of("CWE-79"));
        lowInfoReflect.setSeverity(Severity.INFO);
        lowInfoReflect.setConfidence(50);
        lowInfoReflect.setVerificationNotes("");

        Finding medRedirect = finding("VULNSCOPE-REDIRECT-001", "http://127.0.0.1:" + port + "/go?next=/home", "next", List.of("CWE-601"));
        medRedirect.setSeverity(Severity.MEDIUM);
        medRedirect.setConfidence(80);

        // OpenRedirectVerifier takes 2 requests; maxRequests=2 verifies MEDIUM redirect first and skips INFO reflect
        ScanContext ctx = context(port, 2);
        engine.verify(List.of(lowInfoReflect, medRedirect), ctx, () -> false);

        assertEquals(VerificationStatus.VERIFIED, medRedirect.getVerificationStatus());
        assertEquals(VerificationStatus.DETECTED, lowInfoReflect.getVerificationStatus());
        assertTrue(lowInfoReflect.getVerificationNotes().contains("budget exhausted"));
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

    private static Finding finding(String defId, String endpoint, String param, List<String> cwe) {
        Finding f = new Finding();
        f.setDefinitionId(defId);
        f.setTitle(defId);
        f.setCategory(VulnerabilityCategory.SECURITY_MISCONFIGURATION);
        f.setSeverity(Severity.MEDIUM);
        f.setConfidence(70);
        f.setStatus(FindingStatus.POTENTIAL);
        f.setVerificationStatus(VerificationStatus.DETECTED);
        f.setEndpoint(endpoint);
        f.setParameter(param);
        f.setCwe(cwe);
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
