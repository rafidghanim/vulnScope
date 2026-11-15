package com.vulnscope.scanner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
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
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class DetectionReliabilityIntegrationTest {
    private HttpServer server;

    @AfterEach
    void tearDown() {
        if (server != null) server.stop(0);
    }

    @Test
    void detectsGetFormWithSubmitDefaultReflectedAndStoredXssWhileIgnoringEscapedStorage() throws Exception {
        AtomicReference<String> storedRaw = new AtomicReference<>("");
        AtomicReference<String> storedEscaped = new AtomicReference<>("");
        server = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            String method = ex.getRequestMethod();
            String query = ex.getRequestURI().getRawQuery();
            if ("/".equals(path)) {
                send(ex, 200, "text/html", """
                        <html><body>
                          <a href="/search">Search</a>
                          <a href="/guestbook">Guestbook</a>
                          <a href="/safe-guestbook">Safe Guestbook</a>
                        </body></html>""");
            } else if ("/search".equals(path)) {
                String submit = queryParam(query, "Submit");
                String q = queryParam(query, "q");
                if (!"Submit".equals(submit) || q.isEmpty()) {
                    send(ex, 200, "text/html",
                            "<html><body><form method=\"GET\" action=\"/search\">"
                                    + "<input type=\"text\" name=\"q\">"
                                    + "<input type=\"submit\" name=\"Submit\" value=\"Submit\">"
                                    + "</form></body></html>");
                } else {
                    send(ex, 200, "text/html",
                            "<html><body><input value=\"" + q + "\"></body></html>");
                }
            } else if ("/guestbook".equals(path) && "GET".equals(method)) {
                send(ex, 200, "text/html",
                        "<html><body><form method=\"POST\" action=\"/guestbook\">"
                                + "<input type=\"text\" name=\"comment\"></form>"
                                + "<div class=\"entry\">" + storedRaw.get() + "</div></body></html>");
            } else if ("/guestbook".equals(path) && "POST".equals(method)) {
                Map<String, String> form = parseForm(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                storedRaw.set(form.getOrDefault("comment", ""));
                send(ex, 200, "text/html", "<html><body>Saved</body></html>");
            } else if ("/safe-guestbook".equals(path) && "GET".equals(method)) {
                send(ex, 200, "text/html",
                        "<html><body><form method=\"POST\" action=\"/safe-guestbook\">"
                                + "<input type=\"text\" name=\"comment\"></form>"
                                + "<div class=\"entry\">" + storedEscaped.get() + "</div></body></html>");
            } else if ("/safe-guestbook".equals(path) && "POST".equals(method)) {
                Map<String, String> form = parseForm(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                storedEscaped.set(escapeHtml(form.getOrDefault("comment", "")));
                send(ex, 200, "text/html", "<html><body>Saved</body></html>");
            } else {
                send(ex, 404, "text/plain", "not found");
            }
        });

        int port = server.getAddress().getPort();
        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        policy.setMaxRequests(200);
        policy.setSafePostVerification(true);

        ScanResult res = engine.scan("http://127.0.0.1:" + port + "/", policy, null, ScanObserver.none(), () -> false);

        Finding reflectedAttr = res.getFindings().stream()
                .filter(f -> "VULNSCOPE-REFLECT-001".equals(f.getDefinitionId())
                        && f.getEndpoint() != null && f.getEndpoint().contains("/search"))
                .findFirst().orElse(null);
        assertNotNull(reflectedAttr, "GET form requiring Submit=Submit must be extracted and verified");
        assertEquals(VerificationStatus.VERIFIED, reflectedAttr.getVerificationStatus());

        Finding storedFinding = res.getFindings().stream()
                .filter(f -> "VULNSCOPE-XSS-STORED-001".equals(f.getDefinitionId())
                        && f.getEndpoint() != null && f.getEndpoint().contains("/guestbook"))
                .findFirst().orElse(null);
        assertNotNull(storedFinding, "Unencoded stored XSS on /guestbook should be detected");
        assertEquals(VerificationStatus.VERIFIED, storedFinding.getVerificationStatus());

        assertFalse(res.getFindings().stream().anyMatch(f -> "VULNSCOPE-XSS-STORED-001".equals(f.getDefinitionId())
                && f.getEndpoint() != null && f.getEndpoint().contains("/safe-guestbook")),
                "HTML-encoded stored input must not be reported as Stored XSS");
    }

    @Test
    void detectsLfiDynamicTraversalPostSqliTimingSqliAndPhpInfoWithNegativeControls() throws Exception {
        AtomicInteger dynamicTick = new AtomicInteger();
        server = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            String method = ex.getRequestMethod();
            String query = ex.getRequestURI().getRawQuery();
            if ("/".equals(path)) {
                send(ex, 200, "text/html", """
                        <html><body>
                          <a href="/view?page=home.php">LFI</a>
                          <a href="/doc?file=manual.txt">Dynamic Doc</a>
                          <a href="/sql-post">SQL Post</a>
                          <a href="/time?id=1">Time SQLi</a>
                          <a href="/phpinfo.php">PHPInfo</a>
                          <a href="/docs-about">Docs</a>
                        </body></html>""");
            } else if ("/view".equals(path)) {
                String page = queryParam(query, "page");
                if (page.contains("..") || page.contains("%2e")) {
                    send(ex, 200, "text/html",
                            "Warning: include(" + page + "): failed to open stream: No such file or directory in /var/www/html/view.php");
                } else {
                    send(ex, 200, "text/html", "<html><body>Home page</body></html>");
                }
            } else if ("/doc".equals(path)) {
                String file = queryParam(query, "file");
                if (file.contains("..") || file.contains("%2e")) {
                    send(ex, 404, "text/plain", "not found");
                } else if ("manual.txt".equals(file) || "./manual.txt".equals(file)) {
                    send(ex, 200, "text/plain", "Manual content tick=" + dynamicTick.incrementAndGet());
                } else {
                    send(ex, 404, "text/plain", "not found");
                }
            } else if ("/sql-post".equals(path) && "GET".equals(method)) {
                send(ex, 200, "text/html",
                        "<html><body><form method=\"POST\" action=\"/sql-post\"><input name=\"item\"></form></body></html>");
            } else if ("/sql-post".equals(path) && "POST".equals(method)) {
                Map<String, String> form = parseForm(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                String item = form.getOrDefault("item", "");
                if ("1'".equals(item)) {
                    send(ex, 500, "text/html", "Fatal error: Uncaught mysqli_sql_exception: You have an error in your SQL syntax");
                } else {
                    send(ex, 200, "text/html", "<html><body>Item " + escapeHtml(item) + "</body></html>");
                }
            } else if ("/time".equals(path)) {
                String id = queryParam(query, "id");
                if (id.contains("SLEEP(2)")) {
                    try { Thread.sleep(2_100); } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
                }
                send(ex, 200, "text/html", "<html><body>User row</body></html>");
            } else if ("/phpinfo.php".equals(path)) {
                send(ex, 200, "text/html",
                        "<html><head><title>PHP 8.5.12 - phpinfo()</title></head><body><h1>PHP Version 8.5.12</h1><table><tr><td>Loaded Configuration File</td><td>/etc/php.ini</td></tr></table></body></html>");
            } else if ("/docs-about".equals(path)) {
                send(ex, 200, "text/html",
                        "<html><body><p>Never expose phpinfo on production servers.</p></body></html>");
            } else {
                send(ex, 404, "text/plain", "not found");
            }
        });

        int port = server.getAddress().getPort();
        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        policy.setMaxRequests(250);
        policy.setSafePostVerification(true);

        ScanResult res = engine.scan("http://127.0.0.1:" + port + "/", policy, null, ScanObserver.none(), () -> false);

        Finding lfi = res.getFindings().stream()
                .filter(f -> "VULNSCOPE-LFI-001".equals(f.getDefinitionId()) && f.getEndpoint().contains("/view"))
                .findFirst().orElse(null);
        assertNotNull(lfi, "LFI inclusion signature should be detected");
        assertEquals(VerificationStatus.VERIFIED, lfi.getVerificationStatus());

        Finding trav = res.getFindings().stream()
                .filter(f -> "VULNSCOPE-TRAVERSAL-001".equals(f.getDefinitionId()) && f.getEndpoint().contains("/doc"))
                .findFirst().orElse(null);
        assertNotNull(trav, "Dynamic response content should not block differential traversal detection");

        Finding postSqli = res.getFindings().stream()
                .filter(f -> "VULNSCOPE-SQLI-001".equals(f.getDefinitionId()) && f.getEndpoint().contains("/sql-post"))
                .findFirst().orElse(null);
        assertNotNull(postSqli, "POST SQLi should be detected");
        assertEquals(VerificationStatus.VERIFIED, postSqli.getVerificationStatus());

        Finding timeSqli = res.getFindings().stream()
                .filter(f -> "VULNSCOPE-SQLI-003".equals(f.getDefinitionId()) && f.getEndpoint().contains("/time"))
                .findFirst().orElse(null);
        assertNotNull(timeSqli, "Repeatable time-based SQLi should be detected");
        assertEquals(VerificationStatus.VERIFIED, timeSqli.getVerificationStatus());

        Finding phpinfo = res.getFindings().stream()
                .filter(f -> "VULNSCOPE-INFO-003".equals(f.getDefinitionId()) && f.getEndpoint().contains("/phpinfo.php"))
                .findFirst().orElse(null);
        assertNotNull(phpinfo, "Genuine phpinfo() output should be detected");

        assertNull(res.getFindings().stream()
                .filter(f -> "VULNSCOPE-INFO-003".equals(f.getDefinitionId()) && f.getEndpoint().contains("/docs-about"))
                .findFirst().orElse(null),
                "Ordinary mention of the word phpinfo must not trigger VULNSCOPE-INFO-003");
    }

    private static HttpServer startServer(com.sun.net.httpserver.HttpHandler handler) throws IOException {
        HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        s.setExecutor(Executors.newCachedThreadPool());
        s.createContext("/", handler);
        s.start();
        return s;
    }

    private static String queryParam(String rawQuery, String key) {
        if (rawQuery == null || rawQuery.isBlank()) return "";
        for (String pair : rawQuery.split("&")) {
            int idx = pair.indexOf('=');
            if (idx > 0 && key.equals(URLDecoder.decode(pair.substring(0, idx), StandardCharsets.UTF_8))) {
                return URLDecoder.decode(pair.substring(idx + 1), StandardCharsets.UTF_8);
            }
        }
        return "";
    }

    private static Map<String, String> parseForm(String raw) {
        Map<String, String> map = new LinkedHashMap<>();
        if (raw == null || raw.isBlank()) return map;
        for (String pair : raw.split("&")) {
            int eq = pair.indexOf('=');
            String k = URLDecoder.decode(eq >= 0 ? pair.substring(0, eq) : pair, StandardCharsets.UTF_8);
            String v = eq >= 0 ? URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8) : "";
            map.put(k, v);
        }
        return map;
    }

    private static String escapeHtml(String raw) {
        return raw.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }

    private static void send(HttpExchange ex, int status, String contentType, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", contentType);
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(bytes);
        }
    }
}
