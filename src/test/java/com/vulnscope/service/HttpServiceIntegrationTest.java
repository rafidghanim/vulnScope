package com.vulnscope.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import com.vulnscope.exception.ScanException;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.ScanTarget;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class HttpServiceIntegrationTest {
    private HttpServer server;
    private int port;

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        port = server.getAddress().getPort();

        server.createContext("/redirect", ex -> {
            ex.getResponseHeaders().add("Location", "/final");
            ex.sendResponseHeaders(302, -1);
            ex.close();
        });
        server.createContext("/final", ex -> {
            byte[] body = "<html><title>Final</title></html>".getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "text/html");
            ex.sendResponseHeaders(200, body.length);
            try (OutputStream out = ex.getResponseBody()) { out.write(body); }
        });
        server.createContext("/loop", ex -> {
            ex.getResponseHeaders().add("Location", "/loop");
            ex.sendResponseHeaders(302, -1);
            ex.close();
        });
        server.createContext("/slow", ex -> {
            try { Thread.sleep(1500); } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
            byte[] body = "late".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            try (OutputStream out = ex.getResponseBody()) { out.write(body); }
        });
        server.createContext("/large", ex -> {
            byte[] body = "A".repeat(2_200_000).getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "text/plain");
            ex.sendResponseHeaders(200, body.length);
            try (OutputStream out = ex.getResponseBody()) { out.write(body); }
        });
        server.createContext("/options", ex -> {
            if ("OPTIONS".equalsIgnoreCase(ex.getRequestMethod())) {
                ex.getResponseHeaders().add("Allow", "GET, HEAD, OPTIONS");
                ex.sendResponseHeaders(204, -1);
            } else {
                ex.sendResponseHeaders(405, -1);
            }
            ex.close();
        });
        server.createContext("/", ex -> {
            byte[] body = "<html><body><a href='/final'>Next</a></body></html>".getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "text/html");
            ex.sendResponseHeaders(200, body.length);
            try (OutputStream out = ex.getResponseBody()) { out.write(body); }
        });
        server.start();
    }

    @AfterEach
    void stopServer() {
        if (server != null) server.stop(0);
    }

    @Test
    void followsSameOriginRedirectsAndEnforcesRedirectLimit() throws Exception {
        HttpService http = new HttpService(2, 2, 2, 2_000_000, "VulnScope-Test");
        HttpResponseData response = http.execute(uri("/redirect"), "GET", ScanPolicy.safeDefaults());
        assertEquals(200, response.getStatusCode());
        assertEquals(1, response.getRedirectChain().size());
        assertTrue(response.getBody().contains("Final"));

        assertThrows(ScanException.class, () -> http.execute(uri("/loop"), "GET", ScanPolicy.safeDefaults()));
    }

    @Test
    void enforcesRequestTimeout() {
        HttpService http = new HttpService(1, 1, 2, 2_000_000, "VulnScope-Test");
        assertThrows(ScanException.class, () -> http.execute(uri("/slow"), "GET", ScanPolicy.safeDefaults()));
    }

    @Test
    void truncatesResponsesAtTwoMegabytes() throws Exception {
        HttpService http = new HttpService(2, 5, 2, 2_000_000, "VulnScope-Test");
        HttpResponseData response = http.execute(uri("/large"), "GET", ScanPolicy.safeDefaults());
        assertEquals(200, response.getStatusCode());
        assertEquals(2_000_000, response.getBody().length());
        assertTrue(response.isTruncated());
        assertEquals(false, response.isIncomplete());
        assertEquals(2_000_000, response.getReceivedBytes());
    }

    @Test
    void supportsOptionsRequests() throws Exception {
        HttpService http = new HttpService(2, 2, 2, 2_000_000, "VulnScope-Test");
        HttpResponseData response = http.execute(uri("/options"), "OPTIONS", ScanPolicy.safeDefaults());
        assertEquals(204, response.getStatusCode());
        assertEquals("GET, HEAD, OPTIONS", response.firstHeader("Allow"));
    }

    @Test
    void abortsScanWhenCancelled() {
        ScanEngine engine = new ServiceRegistry().getScanEngine();
        AtomicBoolean cancelled = new AtomicBoolean(true);
        assertThrows(ScanException.class, () -> engine.scan(uri("/").toString(), ScanPolicy.safeDefaults(), ScanObserver.none(), cancelled::get));
    }

    @Test
    void preferredVersionUsesHttp11ForCleartextAndHttp2ForHttps() {
        assertEquals(HttpClient.Version.HTTP_1_1, HttpService.preferredVersion(URI.create("http://localhost:3000/")));
        assertEquals(HttpClient.Version.HTTP_2, HttpService.preferredVersion(URI.create("https://example.local/")));
    }

    @Test
    void cleartextRequestOmitsH2cUpgradeAndSucceedsWhenServerRejectsH2c() throws Exception {
        try (ServerSocket socketServer = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            int rawPort = socketServer.getLocalPort();
            AtomicBoolean sawH2cUpgrade = new AtomicBoolean(false);
            Thread acceptor = new Thread(() -> {
                try (Socket client = socketServer.accept()) {
                    BufferedReader reader = new BufferedReader(new InputStreamReader(client.getInputStream(), StandardCharsets.ISO_8859_1));
                    String line;
                    while ((line = reader.readLine()) != null && !line.isEmpty()) {
                        if (line.toLowerCase().contains("upgrade:") && line.toLowerCase().contains("h2c")) {
                            sawH2cUpgrade.set(true);
                            return; // Simulate Socket.IO / Node.js closing the socket on h2c upgrade
                        }
                    }
                    byte[] body = "<html><body>OK</body></html>".getBytes(StandardCharsets.UTF_8);
                    String resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " + body.length + "\r\nConnection: close\r\n\r\n";
                    client.getOutputStream().write(resp.getBytes(StandardCharsets.ISO_8859_1));
                    client.getOutputStream().write(body);
                    client.getOutputStream().flush();
                } catch (IOException ignored) { }
            });
            acceptor.start();

            HttpService http = new HttpService(2, 2, 2, 2_000_000, "VulnScope-Test");
            HttpResponseData response = http.execute(URI.create("http://127.0.0.1:" + rawPort + "/"), "GET", ScanPolicy.safeDefaults());
            acceptor.join(2000);
            assertEquals(200, response.getStatusCode());
            assertTrue(response.getBody().contains("OK"));
            assertEquals(false, sawH2cUpgrade.get());
        }
    }

    @Test
    void truncatesChunkedResponsesLargerThanTwoMegabytes() throws Exception {
        server.createContext("/chunked-large", ex -> {
            ex.getResponseHeaders().add("Content-Type", "text/plain");
            ex.sendResponseHeaders(200, 0); // 0 forces chunked transfer encoding
            byte[] chunk = "B".repeat(550_000).getBytes(StandardCharsets.UTF_8);
            try (OutputStream out = ex.getResponseBody()) {
                for (int i = 0; i < 4; i++) out.write(chunk);
            }
        });
        HttpService http = new HttpService(2, 5, 2, 2_000_000, "VulnScope-Test");
        HttpResponseData response = http.execute(uri("/chunked-large"), "GET", ScanPolicy.safeDefaults());
        assertEquals(200, response.getStatusCode());
        assertEquals(2_000_000, response.getBody().length());
    }

    @Test
    void crawlerContinuesWhenMetadataProbeFailsAndHonorsCancellation() throws Exception {
        server.createContext("/robots.txt", ex -> ex.close()); // Force premature EOF / IOException
        server.createContext("/sitemap.xml", ex -> {
            byte[] body = "<urlset><url><loc>/final</loc></url></urlset>".getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/xml");
            ex.sendResponseHeaders(200, body.length);
            try (OutputStream out = ex.getResponseBody()) { out.write(body); }
        });

        HttpService http = new HttpService(2, 2, 2, 2_000_000, "VulnScope-Test");
        CrawlerService crawler = new CrawlerService(http, new HtmlAnalysisService());
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);

        HttpResponseData primary = http.execute(uri("/"), "GET", policy);
        ScanContext context = new ScanContext();
        context.setTarget(new ScanTarget(uri("/").toString()));
        context.setPolicy(policy);
        context.setResponses(List.of(primary));

        CrawlResult result = crawler.crawl(context, ScanObserver.none(), () -> false);
        assertTrue(result.pagesCrawled() >= 2);
        assertTrue(context.getEndpoints().stream().anyMatch(e -> e.getUri().getPath().equals("/final")));

        AtomicBoolean cancel = new AtomicBoolean(false);
        assertThrows(ScanException.class, () -> crawler.crawl(context, ScanObserver.none(), () -> {
            cancel.set(true);
            return true;
        }));
    }

    private URI uri(String path) {
        return URI.create("http://127.0.0.1:" + port + path);
    }
}
