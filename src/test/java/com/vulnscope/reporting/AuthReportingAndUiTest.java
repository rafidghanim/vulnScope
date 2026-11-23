package com.vulnscope.reporting;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.vulnscope.auth.AuthConfig;
import com.vulnscope.exception.InvalidTargetException;
import com.vulnscope.model.AccessContext;
import com.vulnscope.model.AuthMethod;
import com.vulnscope.model.AuthState;
import com.vulnscope.model.AuthSummary;
import com.vulnscope.model.Endpoint;
import com.vulnscope.model.EndpointAuthClassification;
import com.vulnscope.model.EndpointSource;
import com.vulnscope.model.Evidence;
import com.vulnscope.model.Finding;
import com.vulnscope.model.FindingStatus;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.ScanResult;
import com.vulnscope.model.ScanStatus;
import com.vulnscope.model.ScanTarget;
import com.vulnscope.model.Severity;
import com.vulnscope.model.VulnerabilityCategory;
import com.vulnscope.service.ReportService;
import com.vulnscope.service.ScanEngine;
import com.vulnscope.service.ScanObserver;
import com.vulnscope.service.ServiceRegistry;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.text.PDFTextStripper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AuthReportingAndUiTest {
    @TempDir Path tempDir;
    private HttpServer server;

    @AfterEach
    void tearDown() {
        if (server != null) server.stop(0);
    }

    @Test
    void rendersAuthenticatedAndAnonymousSummariesInMarkdownAndTxtWithoutSecrets() throws Exception {
        // 1. Anonymous-only report
        ScanResult anon = baseResult("anon-1");
        ReportService reportService = new ReportService();
        Path anonMd = tempDir.resolve("anon.md");
        Path anonTxt = tempDir.resolve("anon.txt");
        reportService.export(anon, anonMd);
        reportService.export(anon, anonTxt);

        String anonMarkdown = Files.readString(anonMd, StandardCharsets.UTF_8);
        String anonText = Files.readString(anonTxt, StandardCharsets.UTF_8);
        assertTrue(anonMarkdown.contains("NOT_CONFIGURED (Anonymous-only assessment)"));
        assertFalse(anonMarkdown.contains("{{"));
        assertTrue(anonText.contains("Authentication Summary:"));
        assertTrue(anonText.contains("NOT_CONFIGURED (Anonymous-only assessment)"));

        // 2. Authenticated report with MFA/session/phase counts and untested routes
        ScanResult authed = baseResult("auth-1");
        AuthSummary summary = new AuthSummary();
        summary.setMethod(AuthMethod.HTML_FORM);
        summary.setFinalState(AuthState.SESSION_EXPIRED);
        summary.setMfaDetected(false);
        summary.setAnonymousRouteCount(4);
        summary.setAuthenticatedRouteCount(6);
        summary.setAuthenticatedOnlyRouteCount(3);
        summary.setAnonymousFindingCount(1);
        summary.setAuthenticatedFindingCount(1);
        summary.setSessionExpirationEvents(1);
        summary.setAnonymousRequestsUsed(20);
        summary.setAuthRequestsUsed(3);
        summary.setAuthenticatedScanRequestsUsed(15);
        summary.setVerificationRequestsUsed(5);
        summary.setUntestedRoutes(List.of("https://app.example.local/admin/audit"));
        authed.setAuthSummary(summary);

        Endpoint pubEp = new Endpoint(URI.create("https://app.example.local/"), "GET", 0, EndpointSource.TARGET, null);
        pubEp.setAccessContext(AccessContext.GUEST);
        pubEp.setAuthClassification(EndpointAuthClassification.PUBLIC);
        Endpoint authEp = new Endpoint(URI.create("https://app.example.local/dashboard"), "GET", 1, EndpointSource.LINK, null);
        authEp.setAccessContext(AccessContext.AUTHENTICATED);
        authEp.setAuthClassification(EndpointAuthClassification.AUTHENTICATED_ONLY);
        authed.setEndpoints(List.of(pubEp, authEp));

        Finding fAnon = finding("VULNSCOPE-HEADER-001", "Missing CSP", AccessContext.GUEST, "https://app.example.local/");
        Finding fAuth = finding("VULNSCOPE-SSTI-001", "Server-Side Template Expression Evaluation", AccessContext.AUTHENTICATED, "https://app.example.local/ssti?q=1");
        authed.setFindings(List.of(fAnon, fAuth));

        Path authMd = tempDir.resolve("auth.md");
        Path authTxt = tempDir.resolve("auth.txt");
        reportService.export(authed, authMd);
        reportService.export(authed, authTxt);

        String md = Files.readString(authMd, StandardCharsets.UTF_8);
        String txt = Files.readString(authTxt, StandardCharsets.UTF_8);
        assertFalse(md.contains("{{"));
        assertTrue(md.contains("SESSION_EXPIRED"));
        assertTrue(md.contains("6 (3)"));
        assertTrue(md.contains("20 / 3 / 15 / 5"));
        assertTrue(md.contains("https://app.example.local/admin/audit"));
        assertTrue(md.contains("| Access Context | AUTHENTICATED |"));
        assertTrue(md.contains("| Access Context | GUEST |"));

        assertTrue(txt.contains("State: SESSION_EXPIRED"));
        assertTrue(txt.contains("AUTHENTICATED_ONLY: 3"));
        assertTrue(txt.contains("Phase Requests (Anon / Auth / Auth-Scan / Verify): 20 / 3 / 15 / 5"));
        assertTrue(txt.contains("https://app.example.local/admin/audit"));
    }

    @Test
    void testAuthenticationTransitionsAndRedactsSecretsEndToEnd() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            if ("/login".equals(path) && "GET".equals(ex.getRequestMethod())) {
                send(ex, 200, "text/html", "<form method='POST' action='/login'><input type='hidden' name='csrf_token' value='csrf-secret-val'><input name='user'><input type='password' name='pass'></form>");
            } else if ("/login".equals(path) && "POST".equals(ex.getRequestMethod())) {
                String body = java.net.URLDecoder.decode(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8), StandardCharsets.UTF_8);
                if (body.contains("pass=TopSecretPass!") && body.contains("csrf-secret-val")) {
                    ex.getResponseHeaders().add("Set-Cookie", "sid=cookie-secret-xyz; Path=/");
                    ex.getResponseHeaders().add("Location", "/app/home");
                    ex.sendResponseHeaders(302, -1);
                    ex.close();
                } else {
                    send(ex, 401, "text/html", "<html><body>Invalid credentials</body></html>");
                }
            } else if ("/app/home".equals(path)) {
                String cookie = ex.getRequestHeaders().getFirst("Cookie");
                if (cookie != null && cookie.contains("sid=cookie-secret-xyz")) {
                    send(ex, 200, "text/html", "<html><body>Welcome Logout</body></html>");
                } else {
                    send(ex, 401, "text/html", "denied");
                }
            } else if ("/mfa-login".equals(path)) {
                send(ex, 200, "text/html", "<html><body>Two-Factor Authentication<form method='POST'><input name='otp' placeholder='Enter OTP'></form></body></html>");
            } else {
                send(ex, 200, "text/html", "<a href='/login'>Login</a>");
            }
        });
        server.start();
        int port = server.getAddress().getPort();
        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);

        // NOT_CONFIGURED
        AuthConfig disabled = new AuthConfig();
        disabled.setEnabled(false);
        assertEquals(AuthState.NOT_CONFIGURED,
                engine.testAuthentication("http://127.0.0.1:" + port + "/", policy, disabled, null).state());

        // AUTHENTICATED via protected probe
        AuthConfig valid = new AuthConfig();
        valid.setEnabled(true);
        valid.setMethod(AuthMethod.HTML_FORM);
        valid.setLoginUrl("http://127.0.0.1:" + port + "/login");
        valid.setUsername("alice");
        valid.setPassword("TopSecretPass!");
        var okRes = engine.testAuthentication("http://127.0.0.1:" + port + "/", policy, valid,
                URI.create("http://127.0.0.1:" + port + "/app/home"));
        assertEquals(AuthState.AUTHENTICATED, okRes.state());
        if (okRes.session() != null) okRes.session().clear();

        // MFA_REQUIRED
        AuthConfig mfaCfg = new AuthConfig();
        mfaCfg.setEnabled(true);
        mfaCfg.setMethod(AuthMethod.HTML_FORM);
        mfaCfg.setLoginUrl("http://127.0.0.1:" + port + "/mfa-login");
        mfaCfg.setUsername("alice");
        mfaCfg.setPassword("TopSecretPass!");
        var mfaRes = engine.testAuthentication("http://127.0.0.1:" + port + "/", policy, mfaCfg, null);
        assertEquals(AuthState.MFA_REQUIRED, mfaRes.state());

        // Full scan + report export never leaks password, cookie, or CSRF token (MD, TXT, and PDF)
        ScanResult scanRes = engine.scan("http://127.0.0.1:" + port + "/", policy, valid, ScanObserver.none(), () -> false);
        Path md = tempDir.resolve("e2e-auth.md");
        Path txt = tempDir.resolve("e2e-auth.txt");
        Path pdf = tempDir.resolve("e2e-auth.pdf");
        new ReportService().export(scanRes, md);
        new ReportService().export(scanRes, txt);
        new ReportService().export(scanRes, pdf);
        String mdContent = Files.readString(md, StandardCharsets.UTF_8);
        String txtContent = Files.readString(txt, StandardCharsets.UTF_8);
        String pdfContent;
        try (PDDocument doc = PDDocument.load(pdf.toFile())) {
            pdfContent = new PDFTextStripper().getText(doc);
        }
        assertTrue(pdfContent.contains("Authentication Summary"));
        for (String secret : List.of("TopSecretPass!", "cookie-secret-xyz", "csrf-secret-val")) {
            assertFalse(mdContent.contains(secret), "Markdown leaked secret: " + secret);
            assertFalse(txtContent.contains(secret), "Text report leaked secret: " + secret);
            assertFalse(pdfContent.contains(secret), "PDF leaked secret: " + secret);
        }
    }

    @Test
    void rendersAuthSummaryAndHandlesHistoricalScansInPdf() throws Exception {
        ReportService reportService = new ReportService();

        // 1. Authenticated ScanResult with MFA_REQUIRED / AUTH_FAILED / SESSION_EXPIRED states
        for (AuthState state : List.of(AuthState.MFA_REQUIRED, AuthState.AUTH_FAILED, AuthState.SESSION_EXPIRED)) {
            ScanResult authed = baseResult("pdf-" + state.name().toLowerCase());
            AuthSummary summary = new AuthSummary();
            summary.setMethod(AuthMethod.HTML_FORM);
            summary.setFinalState(state);
            summary.setMfaDetected(state == AuthState.MFA_REQUIRED);
            summary.setMfaReason(state == AuthState.MFA_REQUIRED ? "OTP input detected" : null);
            summary.setAnonymousRouteCount(2);
            summary.setAuthenticatedRouteCount(4);
            summary.setAuthenticatedOnlyRouteCount(2);
            summary.setAnonymousFindingCount(1);
            summary.setAuthenticatedFindingCount(1);
            summary.setSessionExpirationEvents(state == AuthState.SESSION_EXPIRED ? 1 : 0);
            summary.setAnonymousRequestsUsed(10);
            summary.setAuthRequestsUsed(2);
            summary.setAuthenticatedScanRequestsUsed(8);
            summary.setVerificationRequestsUsed(3);
            authed.setAuthSummary(summary);

            Finding fAnon = finding("VULNSCOPE-HEADER-001", "Missing CSP", AccessContext.GUEST, "https://app.example.local/");
            Finding fAuth = finding("VULNSCOPE-AUTH-002", "Exposed Admin Panel", AccessContext.AUTHENTICATED, "https://app.example.local/admin");
            Evidence redactedEvidence = new Evidence();
            redactedEvidence.setSource("HTTP");
            redactedEvidence.setValue("Authorization: [REDACTED]\nCookie: sid=[REDACTED]");
            fAuth.setEvidence(List.of(redactedEvidence));
            authed.setFindings(List.of(fAnon, fAuth));

            Path pdf = tempDir.resolve("report-" + state.name() + ".pdf");
            reportService.export(authed, pdf);
            try (PDDocument doc = PDDocument.load(pdf.toFile())) {
                String pdfText = new PDFTextStripper().getText(doc);
                assertTrue(pdfText.contains("Authentication Summary"), "Missing Authentication Summary in PDF for " + state);
                assertTrue(pdfText.contains(state.name()), "Missing state " + state + " in PDF");
                assertTrue(pdfText.contains("AUTHENTICATED"), "Missing AUTHENTICATED context in PDF");
                assertTrue(pdfText.contains("GUEST"), "Missing ANONYMOUS context in PDF");
            }
        }

        // 2. Historical ScanResult without AuthSummary or Finding.accessContext
        ScanResult historical = baseResult("historical-1");
        historical.setAuthSummary(null);
        Finding legacyFinding = finding("VULNSCOPE-LEGACY-001", "Legacy Finding", null, "https://app.example.local/legacy");
        legacyFinding.setAccessContext(null);
        historical.setFindings(List.of(legacyFinding));

        Path histMd = tempDir.resolve("historical.md");
        Path histTxt = tempDir.resolve("historical.txt");
        Path histPdf = tempDir.resolve("historical.pdf");
        reportService.export(historical, histMd);
        reportService.export(historical, histTxt);
        reportService.export(historical, histPdf);

        assertTrue(Files.readString(histMd, StandardCharsets.UTF_8).contains("NOT_CONFIGURED (Anonymous-only assessment)"));
        assertTrue(Files.readString(histTxt, StandardCharsets.UTF_8).contains("NOT_CONFIGURED (Anonymous-only assessment)"));
        try (PDDocument doc = PDDocument.load(histPdf.toFile())) {
            String pdfText = new PDFTextStripper().getText(doc);
            assertTrue(pdfText.contains("NOT_CONFIGURED"));
            assertTrue(pdfText.contains("GUEST"));
        }
    }

    @Test
    void scanPropagatesConfiguredProtectedProbeAndRejectsOutOfScopeProbe() throws Exception {
        AtomicBoolean customProbeRequested = new AtomicBoolean(false);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            String cookie = ex.getRequestHeaders().getFirst("Cookie");
            if ("/login".equals(path) && "GET".equals(ex.getRequestMethod())) {
                send(ex, 200, "text/html", "<form method='POST' action='/login'><input name='user'><input type='password' name='pass'></form>");
            } else if ("/login".equals(path) && "POST".equals(ex.getRequestMethod())) {
                ex.getResponseHeaders().add("Set-Cookie", "sid=valid-session; Path=/");
                ex.getResponseHeaders().add("Location", "/");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else if ("/custom-protected".equals(path)) {
                customProbeRequested.set(true);
                if (cookie != null && cookie.contains("sid=valid-session")) {
                    send(ex, 200, "text/html", "<html><body>Protected Dashboard Logout</body></html>");
                } else {
                    send(ex, 401, "text/html", "Unauthorized");
                }
            } else if (cookie != null && cookie.contains("sid=valid-session")) {
                send(ex, 200, "text/html", "<html><body>Welcome Alice <a href='/logout'>Logout</a></body></html>");
            } else {
                send(ex, 200, "text/html", "<a href='/login'>Login</a>");
            }
        });
        server.start();
        int port = server.getAddress().getPort();
        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        policy.setMaxPages(5);

        // 1. Configured in-scope protected probe URL is used during ScanEngine.scan(...)
        AuthConfig withProbe = new AuthConfig();
        withProbe.setEnabled(true);
        withProbe.setMethod(AuthMethod.HTML_FORM);
        withProbe.setLoginUrl("http://127.0.0.1:" + port + "/login");
        withProbe.setUsername("alice");
        withProbe.setPassword("pass123");
        withProbe.setProtectedProbeUrl("/custom-protected");

        ScanResult res = engine.scan("http://127.0.0.1:" + port + "/", policy, withProbe, ScanObserver.none(), () -> false);
        assertEquals(AuthState.AUTHENTICATED, res.getAuthSummary().getFinalState());
        assertTrue(customProbeRequested.get(), "Configured protected probe URL should be requested during scan");

        // 2. Out-of-scope protected probe URL is rejected safely in both scan() and testAuthentication()
        AuthConfig outOfScope = new AuthConfig();
        outOfScope.setEnabled(true);
        outOfScope.setMethod(AuthMethod.HTML_FORM);
        outOfScope.setLoginUrl("http://127.0.0.1:" + port + "/login");
        outOfScope.setUsername("alice");
        outOfScope.setPassword("pass123");
        outOfScope.setProtectedProbeUrl("https://evil.example.com/admin");

        assertThrows(InvalidTargetException.class,
                () -> engine.testAuthentication("http://127.0.0.1:" + port + "/", policy, outOfScope, null));
        assertThrows(InvalidTargetException.class,
                () -> engine.scan("http://127.0.0.1:" + port + "/", policy, outOfScope, ScanObserver.none(), () -> false));
    }

    private static ScanResult baseResult(String id) {
        ScanResult r = new ScanResult();
        r.setId(id);
        r.setTarget(new ScanTarget("https://app.example.local/"));
        r.setOrigin(URI.create("https://app.example.local"));
        r.setTimestamp(LocalDateTime.of(2026, 11, 28, 22, 0));
        r.setStatus(ScanStatus.COMPLETE);
        r.setPolicy(ScanPolicy.safeDefaults());
        return r;
    }

    private static Finding finding(String defId, String title, AccessContext accessContext, String endpoint) {
        Finding f = new Finding();
        f.setId(defId + "-" + accessContext);
        f.setDefinitionId(defId);
        f.setTitle(title);
        f.setCategory(VulnerabilityCategory.SECURITY_MISCONFIGURATION);
        f.setSeverity(Severity.HIGH);
        f.setConfidence(90);
        f.setStatus(FindingStatus.POTENTIAL);
        f.setAccessContext(accessContext);
        f.setEndpoint(endpoint);
        f.setDescription("Test finding");
        f.setRecommendation("Fix it");
        return f;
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
