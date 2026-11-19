package com.vulnscope.verification;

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
import com.vulnscope.model.ScanSettingsState;
import com.vulnscope.service.ScanEngine;
import com.vulnscope.service.ScanObserver;
import com.vulnscope.service.ServiceRegistry;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;
import javax.xml.parsers.DocumentBuilderFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.NodeList;

class PathTraversalCanarySettingsTest {
    private HttpServer server;

    @AfterEach
    void tearDown() {
        if (server != null) server.stop(0);
    }

    @Test
    void honorsChangedScanPolicyLimitsIncludingAbove100Pages() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            if ("/".equals(path)) {
                StringBuilder links = new StringBuilder("<html><body>");
                for (int i = 1; i <= 125; i++) {
                    links.append("<a href=\"/p").append(i).append("\">P").append(i).append("</a>");
                }
                links.append("</body></html>");
                send(ex, 200, "text/html", links.toString());
            } else if (path.startsWith("/p")) {
                send(ex, 200, "text/html", "<html><body>Page " + path + "</body></html>");
            } else {
                send(ex, 404, "text/html", "not found");
            }
        });
        server.start();
        int port = server.getAddress().getPort();
        ScanEngine engine = new ServiceRegistry().getScanEngine();
        String target = "http://127.0.0.1:" + port + "/";

        // 1. Lowered maxPages (e.g. 5) is respected
        ScanSettingsState lowState = new ScanSettingsState();
        lowState.setMaxPages(5);
        lowState.setMaxRequests(50);
        lowState.setRequestDelayMillis(0);
        ScanPolicy lowPolicy = lowState.toScanPolicy(false);
        assertEquals(5, lowPolicy.getMaxPages());
        ScanResult lowRes = engine.scan(target, lowPolicy, null, ScanObserver.none(), () -> false);
        assertEquals(5, lowRes.getPagesCrawled());

        // 2. Raised maxPages (> 100, e.g. 120) and maxRequests (> 250, e.g. 400) are not clamped to 100/250
        ScanSettingsState highState = new ScanSettingsState();
        highState.setMaxPages(120);
        highState.setMaxRequests(400);
        highState.setMaxDepth(6);
        highState.setRequestDelayMillis(0);
        ScanPolicy highPolicy = highState.toScanPolicy(false);
        assertEquals(120, highPolicy.getMaxPages());
        assertEquals(400, highPolicy.getMaxRequests());
        assertEquals(6, highPolicy.getMaxDepth());

        ScanResult highRes = engine.scan(target, highPolicy, null, ScanObserver.none(), () -> false);
        assertEquals(120, highRes.getPagesCrawled(), "Scan must crawl more than 100 pages when maxPages=120");
    }

    @Test
    void settingsFxmlDoesNotExposeRemovedVerificationOverrides() throws Exception {
        try (InputStream in = getClass().getResourceAsStream("/fxml/settings.fxml")) {
            assertNotNull(in, "settings.fxml must exist on classpath");
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setNamespaceAware(true);
            Document doc = factory.newDocumentBuilder().parse(in);
            NodeList textFields = doc.getElementsByTagName("TextField");
            boolean hasCanaryPath = false;
            boolean hasCanaryToken = false;
            boolean hasMaxPages = false;
            for (int i = 0; i < textFields.getLength(); i++) {
                var attrs = textFields.item(i).getAttributes();
                if (attrs == null) continue;
                var fxId = attrs.getNamedItem("fx:id");
                if (fxId == null) continue;
                if ("canaryPathField".equals(fxId.getNodeValue())) hasCanaryPath = true;
                if ("canaryTokenField".equals(fxId.getNodeValue())) hasCanaryToken = true;
                if ("maxPagesField".equals(fxId.getNodeValue())) hasMaxPages = true;
            }
            assertFalse(hasCanaryPath, "Verification Overrides canaryPathField should be removed");
            assertFalse(hasCanaryToken, "Verification Overrides canaryTokenField should be removed");
            assertTrue(hasMaxPages, "settings.fxml must still expose maxPagesField");
        }
    }

    @Test
    void detectsNestedTraversalEscapeAndIgnoresBasenameNormalizedServer() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            String rawQuery = ex.getRequestURI().getRawQuery();
            if ("/".equals(path)) {
                send(ex, 200, "text/html",
                        "<html><body><a href=\"/safe?file=doc.txt\">Safe</a><a href=\"/nested?file=doc.txt\">Nested</a></body></html>");
            } else if ("/safe".equals(path)) {
                String file = queryParam(rawQuery, "file");
                if (file.endsWith("doc.txt")) {
                    send(ex, 200, "text/plain", "document contents for doc.txt");
                } else {
                    send(ex, 404, "text/plain", "not found");
                }
            } else if ("/nested".equals(path)) {
                String file = queryParam(rawQuery, "file").replace("../", "");
                if ("doc.txt".equals(file) || "./doc.txt".equals(file)) {
                    send(ex, 200, "text/plain", "document contents for doc.txt");
                } else {
                    send(ex, 404, "text/plain", "not found");
                }
            } else {
                send(ex, 404, "text/plain", "not found");
            }
        });
        server.start();
        int port = server.getAddress().getPort();

        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanSettingsState state = new ScanSettingsState();
        state.setRequestDelayMillis(0);
        ScanResult res = engine.scan("http://127.0.0.1:" + port + "/", state.toScanPolicy(false), null, ScanObserver.none(), () -> false);

        Finding safeFinding = res.getFindings().stream()
                .filter(f -> "VULNSCOPE-TRAVERSAL-001".equals(f.getDefinitionId()) && f.getEndpoint() != null && f.getEndpoint().contains("/safe"))
                .findFirst().orElse(null);
        Finding nestedFinding = res.getFindings().stream()
                .filter(f -> "VULNSCOPE-TRAVERSAL-001".equals(f.getDefinitionId()) && f.getEndpoint() != null && f.getEndpoint().contains("/nested"))
                .findFirst().orElse(null);
        assertNull(safeFinding, "Basename-normalized endpoint must not produce traversal finding");
        assertNotNull(nestedFinding, "Single-pass traversal sanitizer bypass (....//) must be detected");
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

    private static void send(HttpExchange ex, int status, String contentType, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", contentType);
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(bytes);
        }
    }
}
