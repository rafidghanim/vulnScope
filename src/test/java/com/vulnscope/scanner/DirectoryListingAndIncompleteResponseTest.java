package com.vulnscope.scanner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import com.vulnscope.exception.IncompleteHttpResponseException;
import com.vulnscope.exception.ScanException;
import com.vulnscope.model.Finding;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.ScanTarget;
import com.vulnscope.model.Severity;
import com.vulnscope.model.VulnerabilityCategory;
import com.vulnscope.service.HttpService;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class DirectoryListingAndIncompleteResponseTest {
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
    void detectsApacheNginxAndEmptyDirectoryListingsWhileIgnoringOrdinaryAndSpaHtml() throws Exception {
        String spaRoot = "<!doctype html><html><head><title>App</title></head><body><app-root ng-version=\"16.0.0\"></app-root></body></html>";
        String apacheHtml = "<html><head><title>Index of /ftp</title></head><body><h1>Index of /ftp</h1>"
                + "<table><tr><th>Name</th><th>Last modified</th><th>Size</th></tr>"
                + "<tr><td><a href=\"/?C=N;O=D\">Name</a></td></tr>"
                + "<tr><td><a href=\"/\">Parent Directory</a></td></tr>"
                + "<tr><td><a href=\"/ftp/acquisitions.md\">acquisitions.md</a></td></tr>"
                + "<tr><td><a href=\"/ftp/legal.md\">legal.md</a></td></tr>"
                + "<tr><td><a href=\"#top\">Back to top</a></td></tr>"
                + "<tr><td><a href=\"https://external.example/help\">External</a></td></tr></table></body></html>";
        String nginxHtml = "<html><head><title>Index of /files/</title></head><body><h1>Index of /files/</h1><hr><pre>"
                + "<a href=\"../\">../</a>\n<a href=\"archive.zip\">archive.zip</a></pre><hr></body></html>";
        String expressServeIndexHtml = "<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1>"
                + "<ul id=\"files\"><li><a href=\"example.txt\">example.txt</a></li></ul></body></html>";
        String emptyExpressHtml = "<html><head><title>Index of /backup</title></head><body><h1>Index of /backup</h1><ul id=\"files\"></ul></body></html>";
        String ordinaryIndexTitleHtml = "<html><head><title>Index of APIs</title></head><body><h1>Index of Topics</h1>"
                + "<p>Documentation overview.</p><a href=\"/about\">About</a></body></html>";

        server.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            switch (path) {
                case "/ftp" -> send(ex, 200, "text/html", apacheHtml);
                case "/files" -> send(ex, 200, "text/html", nginxHtml);
                case "/uploads" -> send(ex, 200, "text/html", expressServeIndexHtml);
                case "/backup" -> send(ex, 200, "text/html", emptyExpressHtml);
                case "/.env" -> send(ex, 200, "text/html", ordinaryIndexTitleHtml);
                default -> send(ex, 200, "text/html", spaRoot);
            }
        });
        server.start();

        HttpService http = new HttpService(2, 2, 2, 2_000_000, "VulnScope-Test");
        SensitiveEndpointScanner scanner = new SensitiveEndpointScanner(http);
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);

        HttpResponseData primary = http.execute(URI.create("http://127.0.0.1:" + port + "/"), "GET", policy);
        ScanContext context = new ScanContext();
        context.setTarget(new ScanTarget(primary.getUrl().toString()));
        context.setPolicy(policy);
        context.setResponses(List.of(primary));

        List<Finding> findings = scanner.scan(context);
        assertEquals(4, findings.size());

        Finding apache = findings.stream().filter(f -> f.getEndpoint().endsWith("/ftp")).findFirst().orElseThrow();
        assertEquals("Exposed Directory Listing", apache.getTitle());
        assertEquals(VulnerabilityCategory.INFORMATION_DISCLOSURE, apache.getCategory());
        assertEquals(Severity.MEDIUM, apache.getSeverity());
        assertTrue(apache.getCwe().contains("CWE-548"));
        assertEquals("HIGH", apache.getConfidenceLabel());
        assertTrue(apache.getDescription().contains("acquisitions.md"));
        assertFalse(apache.getDescription().contains("Back to top"));
        assertFalse(apache.getDescription().contains("External"));

        Finding express = findings.stream().filter(f -> f.getEndpoint().endsWith("/uploads")).findFirst().orElseThrow();
        assertEquals("HIGH", express.getConfidenceLabel());
        assertTrue(express.getDescription().contains("example.txt"));

        Finding empty = findings.stream().filter(f -> f.getEndpoint().endsWith("/backup")).findFirst().orElseThrow();
        assertEquals("MEDIUM", empty.getConfidenceLabel());

        assertTrue(findings.stream().anyMatch(f -> f.getEndpoint().endsWith("/files") && "HIGH".equals(f.getConfidenceLabel())));
        assertFalse(findings.stream().anyMatch(f -> f.getEndpoint().endsWith("/.env")));
    }

    @Test
    void retriesTransientIncompleteResponseAndFailsCleanlyOnPersistentIncompleteBody() throws Exception {
        try (ServerSocket socketServer = new ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))) {
            int rawPort = socketServer.getLocalPort();
            AtomicInteger count = new AtomicInteger();
            Thread serverThread = new Thread(() -> {
                while (!socketServer.isClosed()) {
                    try (Socket client = socketServer.accept()) {
                        int n = count.incrementAndGet();
                        byte[] partial = "12345".getBytes(StandardCharsets.UTF_8);
                        if (n == 1 || n >= 3) {
                            // Claim Content-Length: 100 but close after 5 bytes
                            String headers = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 100\r\nConnection: close\r\n\r\n";
                            client.getOutputStream().write(headers.getBytes(StandardCharsets.ISO_8859_1));
                            client.getOutputStream().write(partial);
                            client.getOutputStream().flush();
                        } else {
                            byte[] full = "<html><body>Complete</body></html>".getBytes(StandardCharsets.UTF_8);
                            String headers = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " + full.length + "\r\nConnection: close\r\n\r\n";
                            client.getOutputStream().write(headers.getBytes(StandardCharsets.ISO_8859_1));
                            client.getOutputStream().write(full);
                            client.getOutputStream().flush();
                        }
                    } catch (IOException ignored) { }
                }
            });
            serverThread.setDaemon(true);
            serverThread.start();

            HttpService http = new HttpService(2, 2, 2, 2_000_000, "VulnScope-Test");
            // Attempt 1 fails with incomplete body -> retry Attempt 2 succeeds
            HttpResponseData recovered = http.execute(URI.create("http://127.0.0.1:" + rawPort + "/"), "GET", ScanPolicy.safeDefaults());
            assertTrue(recovered.getBody().contains("Complete"));

            // Persistent incomplete body (Attempts 3 & 4 both truncated) -> must throw ScanException, never discard/return partial
            assertThrows(ScanException.class,
                    () -> http.execute(URI.create("http://127.0.0.1:" + rawPort + "/"), "GET", ScanPolicy.safeDefaults()));
        }
    }

    @Test
    void continuesAfterOneProbeFailureAndHonorsCancellation() throws Exception {
        String spaRoot = "<!doctype html><html><body><app-root></app-root></body></html>";
        server.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            if ("/ftp".equals(path)) {
                ex.close(); // Trigger IOException / ScanException on /ftp
            } else if ("/metrics".equals(path)) {
                send(ex, 200, "text/plain", "# HELP requests_total Total\n# TYPE requests_total counter\n");
            } else {
                send(ex, 200, "text/html", spaRoot);
            }
        });
        server.start();

        HttpService http = new HttpService(2, 2, 2, 2_000_000, "VulnScope-Test");
        SensitiveEndpointScanner scanner = new SensitiveEndpointScanner(http);
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);

        HttpResponseData primary = http.execute(URI.create("http://127.0.0.1:" + port + "/"), "GET", policy);
        ScanContext context = new ScanContext();
        context.setTarget(new ScanTarget(primary.getUrl().toString()));
        context.setPolicy(policy);
        context.setResponses(List.of(primary));

        List<Finding> findings = scanner.scan(context);
        assertTrue(findings.stream().anyMatch(f -> f.getEndpoint().endsWith("/metrics")));
        assertFalse(findings.stream().anyMatch(f -> f.getEndpoint().endsWith("/ftp")));

        Thread.currentThread().interrupt();
        try {
            assertThrows(CancellationException.class, () -> scanner.scan(context));
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    void enforcesSharedRequestBudgetAcrossRetriesModulesAndConcurrentCallers() throws Exception {
        AtomicInteger serverHits = new AtomicInteger();
        server.createContext("/", ex -> {
            serverHits.incrementAndGet();
            send(ex, 200, "text/html", "<html><body><app-root></app-root></body></html>");
        });
        server.start();

        HttpService http = new HttpService(2, 2, 2, 2_000_000, "VulnScope-Test");
        ScanPolicy policy = new ScanPolicy();
        policy.setMaxRequests(4);
        policy.setRequestDelayMillis(0);

        ScanContext context = new ScanContext();
        context.setTarget(new ScanTarget("http://127.0.0.1:" + port + "/"));
        context.setPolicy(policy);
        HttpResponseData primary = http.execute(URI.create("http://127.0.0.1:" + port + "/"), "GET", context, java.util.Map.of());
        context.setResponses(List.of(primary));

        SensitiveEndpointScanner sensitiveScanner = new SensitiveEndpointScanner(http);
        CorsSecurityScanner corsScanner = new CorsSecurityScanner(http);
        sensitiveScanner.scan(context);
        corsScanner.scan(context);

        assertEquals(4, context.getOutboundRequestCount());
        assertEquals(4, serverHits.get());

        // Concurrent budget reservation cannot exceed maxRequests
        ScanContext concurrentContext = new ScanContext();
        ScanPolicy concurrentPolicy = new ScanPolicy();
        concurrentPolicy.setMaxRequests(10);
        concurrentContext.setPolicy(concurrentPolicy);

        ExecutorService pool = Executors.newFixedThreadPool(8);
        CountDownLatch start = new CountDownLatch(1);
        AtomicInteger granted = new AtomicInteger();
        for (int i = 0; i < 32; i++) {
            pool.submit(() -> {
                try { start.await(); } catch (InterruptedException ignored) { }
                if (concurrentContext.tryConsumeRequestBudget()) granted.incrementAndGet();
            });
        }
        start.countDown();
        pool.shutdown();
        assertTrue(pool.awaitTermination(5, TimeUnit.SECONDS));
        assertEquals(10, granted.get());
        assertEquals(10, concurrentContext.getOutboundRequestCount());
    }

    @Test
    void analyzesIncompleteDirectoryListingConservativelyWhileRejectingIncompleteOrdinaryHtmlAndLargeHtml() throws Exception {
        String listingBody = "<html><head><title>Index of /ftp</title></head><body><h1>Index of /ftp</h1>"
                + "<ul id=\"files\"><li><a href=\"acquisitions.md\">acquisitions.md</a></li></ul></body></html>";
        String ordinaryHtml = "<html><head><title>Home</title></head><body><p>" + "x".repeat(50_000) + "</p></body></html>";

        try (ServerSocket socketServer = new ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))) {
            int rawPort = socketServer.getLocalPort();
            Thread serverThread = new Thread(() -> {
                while (!socketServer.isClosed()) {
                    try (Socket client = socketServer.accept()) {
                        var reader = new java.io.BufferedReader(new java.io.InputStreamReader(client.getInputStream(), StandardCharsets.ISO_8859_1));
                        String requestLine = reader.readLine();
                        String line;
                        while ((line = reader.readLine()) != null && !line.isEmpty()) { }
                        String path = requestLine == null ? "/" : requestLine.split(" ")[1];

                        if ("/ftp".equals(path)) {
                            byte[] bytes = listingBody.getBytes(StandardCharsets.UTF_8);
                            int declared = bytes.length + 12; // Simulate 12-byte Content-Length mismatch
                            String headers = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " + declared + "\r\nConnection: close\r\n\r\n";
                            client.getOutputStream().write(headers.getBytes(StandardCharsets.ISO_8859_1));
                            client.getOutputStream().write(bytes);
                            client.getOutputStream().flush();
                        } else if ("/files".equals(path)) {
                            byte[] bytes = "<html><head><title>Ordinary</title></head><body><p>Incomplete ordinary HTML</p>".getBytes(StandardCharsets.UTF_8);
                            int declared = bytes.length + 20;
                            String headers = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " + declared + "\r\nConnection: close\r\n\r\n";
                            client.getOutputStream().write(headers.getBytes(StandardCharsets.ISO_8859_1));
                            client.getOutputStream().write(bytes);
                            client.getOutputStream().flush();
                        } else if ("/backup".equals(path)) {
                            // Chunked transfer encoding valid directory listing
                            byte[] bytes = listingBody.replace("/ftp", "/backup").getBytes(StandardCharsets.UTF_8);
                            String headers = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                            client.getOutputStream().write(headers.getBytes(StandardCharsets.ISO_8859_1));
                            String chunk = Integer.toHexString(bytes.length) + "\r\n";
                            client.getOutputStream().write(chunk.getBytes(StandardCharsets.ISO_8859_1));
                            client.getOutputStream().write(bytes);
                            client.getOutputStream().write("\r\n0\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
                            client.getOutputStream().flush();
                        } else if ("/uploads".equals(path)) {
                            byte[] bytes = ordinaryHtml.getBytes(StandardCharsets.UTF_8);
                            String headers = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " + bytes.length + "\r\nConnection: close\r\n\r\n";
                            client.getOutputStream().write(headers.getBytes(StandardCharsets.ISO_8859_1));
                            client.getOutputStream().write(bytes);
                            client.getOutputStream().flush();
                        } else {
                            byte[] bytes = "<!doctype html><html><body><app-root></app-root></body></html>".getBytes(StandardCharsets.UTF_8);
                            String headers = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " + bytes.length + "\r\nConnection: close\r\n\r\n";
                            client.getOutputStream().write(headers.getBytes(StandardCharsets.ISO_8859_1));
                            client.getOutputStream().write(bytes);
                            client.getOutputStream().flush();
                        }
                    } catch (IOException ignored) { }
                }
            });
            serverThread.setDaemon(true);
            serverThread.start();

            HttpService http = new HttpService(2, 2, 2, 2_000_000, "VulnScope-Test");
            IncompleteHttpResponseException ex = assertThrows(IncompleteHttpResponseException.class,
                    () -> http.execute(URI.create("http://127.0.0.1:" + rawPort + "/ftp"), "GET", ScanPolicy.safeDefaults()));
            assertTrue(ex.getPartialResponse().isIncomplete());
            assertEquals(listingBody.length(), ex.getPartialResponse().getReceivedBytes());
            assertEquals(listingBody.length() + 12, ex.getPartialResponse().getContentLength());

            ScanPolicy policy = ScanPolicy.safeDefaults();
            policy.setRequestDelayMillis(0);
            ScanContext context = new ScanContext();
            context.setTarget(new ScanTarget("http://127.0.0.1:" + rawPort + "/"));
            context.setPolicy(policy);
            HttpResponseData primary = http.execute(URI.create("http://127.0.0.1:" + rawPort + "/"), "GET", context, java.util.Map.of());
            context.setResponses(List.of(primary));

            List<Finding> findings = new SensitiveEndpointScanner(http).scan(context);
            Finding ftpFinding = findings.stream().filter(f -> f.getEndpoint().endsWith("/ftp")).findFirst().orElseThrow();
            assertEquals("MEDIUM", ftpFinding.getConfidenceLabel());
            assertTrue(ftpFinding.getEvidence().getFirst().getValue().contains("Incomplete HTTP 200"));
            assertTrue(ftpFinding.getEvidence().getFirst().getValue().contains(listingBody.length() + " / " + (listingBody.length() + 12)));

            Finding backupFinding = findings.stream().filter(f -> f.getEndpoint().endsWith("/backup")).findFirst().orElseThrow();
            assertEquals("HIGH", backupFinding.getConfidenceLabel());

            assertFalse(findings.stream().anyMatch(f -> f.getEndpoint().endsWith("/files")));
            assertFalse(findings.stream().anyMatch(f -> f.getEndpoint().endsWith("/uploads")));
        }
    }

    private void send(com.sun.net.httpserver.HttpExchange ex, int status, String contentType, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", contentType);
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = ex.getResponseBody()) { out.write(bytes); }
    }
}
