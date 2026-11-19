package com.vulnscope.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.vulnscope.exception.ScanException;
import com.vulnscope.model.AccessContext;
import com.vulnscope.model.AuthState;
import com.vulnscope.model.EndpointAuthClassification;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.ScanResult;
import com.vulnscope.service.ReportService;
import com.vulnscope.service.ScanEngine;
import com.vulnscope.service.ScanObserver;
import com.vulnscope.service.ServiceRegistry;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class Stage5AutoAuthIntegrationTest {
    @TempDir Path tempDir;
    private HttpServer server;

    @AfterEach
    void tearDown() {
        if (server != null) server.stop(0);
    }

    @Test
    void rootUrlScanDiscoversLoginFormAuthenticatesAndCrawlsWithoutManualLoginUrl() throws Exception {
        AtomicInteger rootHits = new AtomicInteger(0);
        AtomicInteger registerSubmits = new AtomicInteger(0);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            String cookie = ex.getRequestHeaders().getFirst("Cookie");
            boolean authed = cookie != null && cookie.contains("sid=stage5-valid");
            if ("/".equals(path)) {
                rootHits.incrementAndGet();
                if (authed) {
                    send(ex, 200, "text/html", "<html><body>Welcome Alice <a href='/vault'>Vault</a> <a href='/logout'>Logout</a></body></html>");
                } else {
                    send(ex, 200, "text/html", "<html><body><form action='/search' method='get'><input name='q'></form><a href='/register'>Register</a> <a href='/signin'>Sign In</a></body></html>");
                }
            } else if ("/register".equals(path)) {
                if ("POST".equals(ex.getRequestMethod())) registerSubmits.incrementAndGet();
                send(ex, 200, "text/html", "<html><body><form action='/register' method='post'><input name='email' type='email'><input name='password' type='password'><input name='confirm_password' type='password'></form></body></html>");
            } else if ("/signin".equals(path) && "GET".equals(ex.getRequestMethod())) {
                send(ex, 200, "text/html", "<html><body><h2>Sign In</h2><form action='/signin' method='post'><input type='hidden' name='csrf_token' value='fresh-csrf-999'><input name='username' autocomplete='username'><input type='password' name='password' autocomplete='current-password'><button type='submit'>Log In</button></form></body></html>");
            } else if ("/signin".equals(path) && "POST".equals(ex.getRequestMethod())) {
                String body = URLDecoder.decode(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8), StandardCharsets.UTF_8);
                if (body.contains("username=alice") && body.contains("password=Stage5Secret!") && body.contains("csrf_token=fresh-csrf-999")) {
                    ex.getResponseHeaders().add("Set-Cookie", "sid=stage5-valid; Path=/; HttpOnly");
                    ex.getResponseHeaders().add("Location", "/vault");
                    ex.sendResponseHeaders(302, -1);
                    ex.close();
                } else {
                    send(ex, 401, "text/html", "Invalid credentials");
                }
            } else if ("/vault".equals(path)) {
                if (authed) {
                    send(ex, 200, "text/html", "<html><body><h1>Secret Vault</h1><a href='/vault/keys'>Keys</a> Logout</body></html>");
                } else {
                    send(ex, 401, "text/html", "Unauthorized");
                }
            } else if ("/vault/keys".equals(path)) {
                send(ex, authed ? 200 : 401, "text/html", authed ? "<html><body>Keys Page Logout</body></html>" : "Unauthorized");
            } else {
                send(ex, 404, "text/html", "Not found");
            }
        });
        server.start();
        int port = server.getAddress().getPort();

        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        policy.setMaxPages(15);

        AuthConfig cfg = new AuthConfig();
        cfg.setAutoDiscoveryEnabled(true);
        cfg.setUsername("alice");
        cfg.setPassword("Stage5Secret!");
        // Note: loginUrl is NOT set!

        ScanResult res = engine.scan("http://127.0.0.1:" + port + "/", policy, cfg, ScanObserver.none(), () -> false);
        assertNotNull(res.getAuthSummary());
        assertEquals(AuthState.AUTHENTICATED, res.getAuthSummary().getFinalState());
        assertTrue(res.getAuthSummary().getDiscoveredLoginUrl().endsWith("/signin"));
        assertEquals(0, registerSubmits.get(), "Must never submit to registration form");
        assertTrue(res.getEndpoints().stream().anyMatch(ep -> ep.getUri().getPath().equals("/vault/keys")
                && ep.getAuthClassification() == EndpointAuthClassification.AUTHENTICATED_ONLY));

        // Verify secrets cleared and never leaked in reports
        assertEquals(0, cfg.getPassword().length);
        assertNull(cfg.getUsername());
        Path md = tempDir.resolve("stage5.md");
        new ReportService().export(res, md);
        String mdText = Files.readString(md, StandardCharsets.UTF_8);
        assertFalse(mdText.contains("Stage5Secret!"));
        assertFalse(mdText.contains("stage5-valid"));
        assertFalse(mdText.contains("fresh-csrf-999"));
    }

    @Test
    void credentialsRequiredPromptsOnceAndResumesWithoutRestartingPhaseA() throws Exception {
        AtomicInteger anonHomeHits = new AtomicInteger(0);
        AtomicBoolean promptInvoked = new AtomicBoolean(false);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            String cookie = ex.getRequestHeaders().getFirst("Cookie");
            boolean authed = cookie != null && cookie.contains("sid=prompt-ok");
            if ("/".equals(path)) {
                if (!authed) anonHomeHits.incrementAndGet();
                send(ex, 200, "text/html", authed
                        ? "<html><body>Welcome <a href='/private'>Private</a> Logout</body></html>"
                        : "<html><body><a href='/login'>Login</a></body></html>");
            } else if ("/login".equals(path) && "GET".equals(ex.getRequestMethod())) {
                send(ex, 200, "text/html", "<form action='/login' method='post'><input name='user'><input type='password' name='pass'></form>");
            } else if ("/login".equals(path) && "POST".equals(ex.getRequestMethod())) {
                String body = URLDecoder.decode(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8), StandardCharsets.UTF_8);
                if (body.contains("user=bob") && body.contains("pass=PromptPass9")) {
                    ex.getResponseHeaders().add("Set-Cookie", "sid=prompt-ok; Path=/");
                    ex.getResponseHeaders().add("Location", "/private");
                    ex.sendResponseHeaders(302, -1);
                    ex.close();
                } else {
                    send(ex, 401, "text/html", "Bad credentials");
                }
            } else if ("/private".equals(path)) {
                send(ex, authed ? 200 : 401, "text/html", authed ? "<html><body>Private Area Logout</body></html>" : "Unauthorized");
            } else {
                send(ex, 404, "text/html", "Not found");
            }
        });
        server.start();
        int port = server.getAddress().getPort();

        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);

        // 1. Without CredentialProvider: stops at CREDENTIALS_REQUIRED and preserves Phase A results
        AuthConfig noCreds = new AuthConfig();
        noCreds.setAutoDiscoveryEnabled(true);
        noCreds.setAutoRegisterEnabled(false);
        ScanResult waitingRes = engine.scan("http://127.0.0.1:" + port + "/", policy, noCreds, ScanObserver.none(), () -> false);
        assertEquals(AuthState.CREDENTIALS_REQUIRED, waitingRes.getAuthSummary().getFinalState());
        assertTrue(waitingRes.getEndpoints().stream().anyMatch(ep -> ep.getAccessContext() == AccessContext.GUEST));
        assertFalse(waitingRes.getEndpoints().stream().anyMatch(ep -> ep.getUri().getPath().equals("/private")));

        // 2. With CredentialProvider: prompts once and resumes Phase B without restarting Phase A
        int hitsBeforeResume = anonHomeHits.get();
        AuthConfig promptCfg = new AuthConfig();
        promptCfg.setAutoDiscoveryEnabled(true);
        CredentialProvider provider = req -> {
            promptInvoked.set(true);
            assertTrue(req.discoveredLoginUrl().toString().endsWith("/login"));
            return CredentialProvider.CredentialPromptResult.of("bob", "PromptPass9".toCharArray());
        };
        ScanResult resumed = engine.scan("http://127.0.0.1:" + port + "/", policy, promptCfg, provider, ScanObserver.none(), () -> false);
        assertTrue(promptInvoked.get());
        assertEquals(AuthState.AUTHENTICATED, resumed.getAuthSummary().getFinalState());
        assertEquals(hitsBeforeResume, anonHomeHits.get() - hitsBeforeResume,
                "Phase A must execute exactly once per scan without restarting after credential prompt");
        assertTrue(resumed.getEndpoints().stream().anyMatch(ep -> ep.getUri().getPath().equals("/private")
                && ep.getAuthClassification() == EndpointAuthClassification.AUTHENTICATED_ONLY));
    }

    @Test
    void caseCAnonymousScanSkipsPromptWhenAuthenticationIsUnnecessary() throws Exception {
        AtomicBoolean promptCalled = new AtomicBoolean(false);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", ex -> send(ex, 200, "text/html",
                "<html><body><h1>Public Docs</h1><form action='/search' method='get'><input name='q'></form></body></html>"));
        server.start();
        int port = server.getAddress().getPort();

        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        AuthConfig auto = new AuthConfig();
        auto.setAutoDiscoveryEnabled(true);

        ScanResult res = engine.scan("http://127.0.0.1:" + port + "/", policy, auto,
                req -> { promptCalled.set(true); return CredentialProvider.CredentialPromptResult.skipped(); },
                ScanObserver.none(), () -> false);
        assertFalse(promptCalled.get(), "CredentialProvider must not be invoked when no login form or auth denial exists");
        assertNull(res.getAuthSummary());
    }

    @Test
    void supportsGetLoginFormDynamicCsrfRefreshInvalidCredentialsCaptchaAndMfaStopping() throws Exception {
        AtomicInteger csrfCounter = new AtomicInteger(0);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            String query = ex.getRequestURI().getRawQuery();
            String cookie = ex.getRequestHeaders().getFirst("Cookie");
            if ("/get-login".equals(path)) {
                if (query != null && query.contains("user=alice") && query.contains("pass=ok")) {
                    ex.getResponseHeaders().add("Set-Cookie", "sid=get-ok; Path=/");
                    send(ex, 200, "text/html", "<html><body>Welcome Dashboard Logout</body></html>");
                } else {
                    send(ex, 200, "text/html", "<form action='/get-login' method='get'><input name='user'><input type='password' name='pass'></form>");
                }
            } else if ("/csrf-refresh".equals(path) && "GET".equals(ex.getRequestMethod())) {
                int n = csrfCounter.incrementAndGet();
                send(ex, 200, "text/html", "<form action='/csrf-refresh' method='post'><input type='hidden' name='_csrf' value='tok-" + n + "'><input name='user'><input type='password' name='pass'></form>");
            } else if ("/csrf-refresh".equals(path) && "POST".equals(ex.getRequestMethod())) {
                String body = URLDecoder.decode(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8), StandardCharsets.UTF_8);
                if (body.contains("_csrf=tok-1")) {
                    send(ex, 403, "text/html", "CSRF invalid token");
                } else if (body.contains("_csrf=tok-2") && body.contains("pass=ok")) {
                    ex.getResponseHeaders().add("Set-Cookie", "sid=csrf-ok; Path=/");
                    ex.getResponseHeaders().add("Location", "/dash");
                    ex.sendResponseHeaders(302, -1);
                    ex.close();
                } else {
                    send(ex, 401, "text/html", "Invalid credentials");
                }
            } else if ("/dash".equals(path)) {
                send(ex, cookie != null && cookie.contains("sid=csrf-ok") ? 200 : 401, "text/html", "<html><body>Dashboard Logout</body></html>");
            } else if ("/captcha-login".equals(path)) {
                send(ex, 200, "text/html", "<html><body><div class='g-recaptcha'></div><form action='/captcha-login' method='post'><input name='user'><input type='password' name='pass'></form></body></html>");
            } else if ("/email-verify".equals(path)) {
                send(ex, 200, "text/html", "<html><body>Please verify your email address before continuing.<form action='/email-verify' method='post'><input name='user'><input type='password' name='pass'></form></body></html>");
            } else {
                send(ex, 200, "text/html", "OK");
            }
        });
        server.start();
        int port = server.getAddress().getPort();
        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);

        // GET login form
        AuthConfig getCfg = new AuthConfig();
        getCfg.setEnabled(true);
        getCfg.setLoginUrl("http://127.0.0.1:" + port + "/get-login");
        getCfg.setUsername("alice");
        getCfg.setPassword("ok");
        getCfg.setSuccessIndicator("Welcome Dashboard");
        assertEquals(AuthState.AUTHENTICATED,
                engine.testAuthentication("http://127.0.0.1:" + port + "/", policy, getCfg, null).state());

        // Dynamic CSRF refresh on 403
        AuthConfig csrfCfg = new AuthConfig();
        csrfCfg.setEnabled(true);
        csrfCfg.setLoginUrl("http://127.0.0.1:" + port + "/csrf-refresh");
        csrfCfg.setUsername("alice");
        csrfCfg.setPassword("ok");
        assertEquals(AuthState.AUTHENTICATED,
                engine.testAuthentication("http://127.0.0.1:" + port + "/", policy, csrfCfg, null).state());

        // Invalid credentials -> AUTH_FAILED
        AuthConfig badCfg = new AuthConfig();
        badCfg.setEnabled(true);
        badCfg.setLoginUrl("http://127.0.0.1:" + port + "/csrf-refresh");
        badCfg.setUsername("alice");
        badCfg.setPassword("wrong");
        assertEquals(AuthState.AUTH_FAILED,
                engine.testAuthentication("http://127.0.0.1:" + port + "/", policy, badCfg, null).state());

        // CAPTCHA -> AUTHENTICATION_INTERVENTION_REQUIRED
        AuthConfig capCfg = new AuthConfig();
        capCfg.setEnabled(true);
        capCfg.setLoginUrl("http://127.0.0.1:" + port + "/captcha-login");
        capCfg.setUsername("alice");
        capCfg.setPassword("ok");
        assertEquals(AuthState.AUTHENTICATION_INTERVENTION_REQUIRED,
                engine.testAuthentication("http://127.0.0.1:" + port + "/", policy, capCfg, null).state());

        // Email verification -> AUTHENTICATION_INTERVENTION_REQUIRED
        AuthConfig emailCfg = new AuthConfig();
        emailCfg.setEnabled(true);
        emailCfg.setLoginUrl("http://127.0.0.1:" + port + "/email-verify");
        emailCfg.setUsername("alice");
        emailCfg.setPassword("ok");
        assertEquals(AuthState.AUTHENTICATION_INTERVENTION_REQUIRED,
                engine.testAuthentication("http://127.0.0.1:" + port + "/", policy, emailCfg, null).state());
    }

    @Test
    void rejectsOutOfScopeLoginFormAndRespectsBudgetAndCancellation() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", ex -> send(ex, 200, "text/html",
                "<html><body><form action='https://evil.example.com/login' method='post'><input name='user'><input type='password' name='pass'></form></body></html>"));
        server.start();
        int port = server.getAddress().getPort();

        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        policy.setSameOriginOnly(true);
        policy.setMaxRequests(25);

        // Out-of-scope login form action is ignored by AuthDiscoveryService
        AuthConfig auto = new AuthConfig();
        auto.setAutoDiscoveryEnabled(true);
        auto.setUsername("alice");
        auto.setPassword("secret");
        ScanResult res = engine.scan("http://127.0.0.1:" + port + "/", policy, auto, ScanObserver.none(), () -> false);
        assertNull(res.getAuthSummary(), "Out-of-scope login form must not be selected");
        assertTrue(res.getRequestCount() <= policy.getMaxRequests(), "Request budget must be enforced");

        // Cancellation during scan throws ScanException cleanly and wipes secrets
        AuthConfig cancelCfg = new AuthConfig();
        cancelCfg.setAutoDiscoveryEnabled(true);
        cancelCfg.setUsername("alice");
        cancelCfg.setPassword("CancelSecret!");
        assertThrows(ScanException.class, () ->
                engine.scan("http://127.0.0.1:" + port + "/", policy, cancelCfg, ScanObserver.none(), () -> true));
        assertEquals(0, cancelCfg.getPassword().length);
        assertNull(cancelCfg.getUsername());
    }

    @Test
    void autoRegistersFromCrawlDiscoveredRegisterPageAndReportsWithoutLeakingPassword() throws Exception {
        java.util.concurrent.ConcurrentHashMap<String, String> users = new java.util.concurrent.ConcurrentHashMap<>();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            String cookie = ex.getRequestHeaders().getFirst("Cookie");
            boolean authed = cookie != null && cookie.contains("sid=reg-auth-ok");
            if ("/".equals(path)) {
                send(ex, 200, "text/html", authed
                        ? "<html><body>Welcome <a href='/member'>Member Area</a> Logout</body></html>"
                        : "<html><body><a href='/register'>Register</a> <a href='/signin'>Sign In</a></body></html>");
            } else if ("/register".equals(path) && "GET".equals(ex.getRequestMethod())) {
                send(ex, 200, "text/html",
                        "<html><body><form action='/register' method='post'>"
                        + "<input type='hidden' name='csrf_token' value='reg-csrf-1'>"
                        + "<input name='username' type='text'>"
                        + "<input name='email' type='email'>"
                        + "<input name='password' type='password'>"
                        + "<input name='confirm_password' type='password'>"
                        + "</form></body></html>");
            } else if ("/register".equals(path) && "POST".equals(ex.getRequestMethod())) {
                String body = URLDecoder.decode(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8), StandardCharsets.UTF_8);
                java.util.Map<String, String> params = new java.util.HashMap<>();
                for (String pair : body.split("&")) {
                    String[] kv = pair.split("=", 2);
                    if (kv.length == 2) params.put(kv[0], kv[1]);
                }
                String u = params.get("username");
                String p = params.get("password");
                String cp = params.get("confirm_password");
                if (u != null && u.startsWith("testscan") && u.equals(p) && u.equals(cp)
                        && "reg-csrf-1".equals(params.get("csrf_token"))) {
                    users.put(u, p);
                    ex.getResponseHeaders().add("Location", "/signin");
                    ex.sendResponseHeaders(302, -1);
                    ex.close();
                } else {
                    send(ex, 400, "text/html", "Invalid registration");
                }
            } else if ("/signin".equals(path) && "GET".equals(ex.getRequestMethod())) {
                send(ex, 200, "text/html",
                        "<form action='/signin' method='post'><input name='username'><input name='password' type='password'></form>");
            } else if ("/signin".equals(path) && "POST".equals(ex.getRequestMethod())) {
                String body = URLDecoder.decode(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8), StandardCharsets.UTF_8);
                java.util.Map<String, String> params = new java.util.HashMap<>();
                for (String pair : body.split("&")) {
                    String[] kv = pair.split("=", 2);
                    if (kv.length == 2) params.put(kv[0], kv[1]);
                }
                String u = params.get("username");
                String p = params.get("password");
                if (u != null && p != null && p.equals(users.get(u))) {
                    ex.getResponseHeaders().add("Set-Cookie", "sid=reg-auth-ok; Path=/");
                    ex.getResponseHeaders().add("Location", "/member");
                    ex.sendResponseHeaders(302, -1);
                    ex.close();
                } else {
                    send(ex, 401, "text/html", "Invalid credentials");
                }
            } else if ("/member".equals(path)) {
                send(ex, authed ? 200 : 401, "text/html", authed ? "<html><body>Member Dashboard Logout</body></html>" : "Unauthorized");
            } else {
                send(ex, 404, "text/html", "Not found");
            }
        });
        server.start();
        int port = server.getAddress().getPort();

        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);

        AuthConfig cfg = new AuthConfig();
        cfg.setAutoDiscoveryEnabled(true);
        cfg.setAutoRegisterEnabled(true);
        // No manual loginUrl, no manual registerUrl, no pre-configured credentials

        ScanResult res = engine.scan("http://127.0.0.1:" + port + "/", policy, cfg, ScanObserver.none(), () -> false);
        assertNotNull(res.getAuthSummary());
        assertTrue(res.getAuthSummary().isAutoRegistrationAttempted());
        assertTrue(res.getAuthSummary().isAutoRegistrationSucceeded());
        assertNotNull(res.getAuthSummary().getRegisteredUsername());
        assertTrue(res.getAuthSummary().getRegisteredUsername().matches("testscan\\d+"));
        assertTrue(res.getAuthSummary().getRegistrationUrl().endsWith("/register"));
        assertEquals(AuthState.AUTHENTICATED, res.getAuthSummary().getFinalState());
        assertTrue(res.getEndpoints().stream().anyMatch(ep -> ep.getUri().getPath().equals("/member")
                && ep.getAuthClassification() == EndpointAuthClassification.AUTHENTICATED_ONLY));

        Path md = tempDir.resolve("auto-reg.md");
        Path txt = tempDir.resolve("auto-reg.txt");
        new ReportService().export(res, md);
        new ReportService().export(res, txt);
        String mdText = Files.readString(md, StandardCharsets.UTF_8);
        String txtText = Files.readString(txt, StandardCharsets.UTF_8);
        assertTrue(mdText.contains("Auto-Registration"));
        assertTrue(mdText.contains(res.getAuthSummary().getRegisteredUsername()));
        assertTrue(txtText.contains("Auto-Registration: Succeeded"));
        assertFalse(mdText.contains("reg-auth-ok"));
        assertFalse(txtText.contains("reg-auth-ok"));
    }

    @Test
    void ignoresNonChallengeCaptchaProseAndCommentsWhileDetectingCaptchaInputs() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            String cookie = ex.getRequestHeaders().getFirst("Cookie");
            if ("/prose-login".equals(path) && "GET".equals(ex.getRequestMethod())) {
                send(ex, 200, "text/html",
                        "<html><body><!-- captcha disabled in dev --><p>No captcha needed here.</p>"
                                + "<form action='/prose-login' method='post'><input name='user'><input type='password' name='pass'></form></body></html>");
            } else if ("/prose-login".equals(path) && "POST".equals(ex.getRequestMethod())) {
                ex.getResponseHeaders().add("Set-Cookie", "sid=prose-ok; Path=/");
                ex.getResponseHeaders().add("Location", "/dash");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else if ("/input-captcha".equals(path)) {
                send(ex, 200, "text/html",
                        "<html><body><form action='/input-captcha' method='post'><input name='user'><input type='password' name='pass'>"
                                + "<input name='captcha_code'></form></body></html>");
            } else if ("/dash".equals(path)) {
                send(ex, cookie != null && cookie.contains("sid=prose-ok") ? 200 : 401, "text/html", "<html><body>Welcome Dashboard Logout</body></html>");
            } else {
                send(ex, 200, "text/html", "OK");
            }
        });
        server.start();
        int port = server.getAddress().getPort();
        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);

        AuthConfig proseCfg = new AuthConfig();
        proseCfg.setEnabled(true);
        proseCfg.setLoginUrl("http://127.0.0.1:" + port + "/prose-login");
        proseCfg.setUsername("alice");
        proseCfg.setPassword("ok");
        assertEquals(AuthState.AUTHENTICATED,
                engine.testAuthentication("http://127.0.0.1:" + port + "/", policy, proseCfg, null).state());

        AuthConfig inputCapCfg = new AuthConfig();
        inputCapCfg.setEnabled(true);
        inputCapCfg.setLoginUrl("http://127.0.0.1:" + port + "/input-captcha");
        inputCapCfg.setUsername("alice");
        inputCapCfg.setPassword("ok");
        assertEquals(AuthState.AUTHENTICATION_INTERVENTION_REQUIRED,
                engine.testAuthentication("http://127.0.0.1:" + port + "/", policy, inputCapCfg, null).state());
    }

    @Test
    void cancelsCleanlyWhileBlockedInCredentialProviderAndClearsSecrets() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            if ("/".equals(path)) {
                send(ex, 200, "text/html", "<html><body><a href='/login'>Login</a></body></html>");
            } else if ("/login".equals(path)) {
                send(ex, 200, "text/html", "<form action='/login' method='post'><input name='username'><input type='password' name='password'></form>");
            } else {
                send(ex, 404, "text/html", "Not found");
            }
        });
        server.start();
        int port = server.getAddress().getPort();

        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        AuthConfig cfg = new AuthConfig();
        cfg.setAutoDiscoveryEnabled(true);
        cfg.setAutoRegisterEnabled(false);

        AtomicBoolean cancelled = new AtomicBoolean(false);
        CredentialProvider provider = prompt -> {
            cancelled.set(true);
            return CredentialProvider.CredentialPromptResult.skipped();
        };

        assertThrows(ScanException.class, () ->
                engine.scan("http://127.0.0.1:" + port + "/", policy, cfg, provider, ScanObserver.none(), cancelled::get));
        assertEquals(0, cfg.getPassword().length);
        assertNull(cfg.getUsername());
    }

    @Test
    void autoDiscoveredLoginStopsOnMfaRequiredWithoutRunningPhaseB() throws Exception {
        AtomicBoolean mfaReached = new AtomicBoolean(false);
        AtomicInteger postMfaMemberHits = new AtomicInteger();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            if ("/".equals(path)) {
                send(ex, 200, "text/html", "<html><body><a href='/login'>Login</a><a href='/member'>Member</a></body></html>");
            } else if ("/login".equals(path) && "GET".equals(ex.getRequestMethod())) {
                send(ex, 200, "text/html", "<form action='/login' method='post'><input name='username'><input type='password' name='password'></form>");
            } else if ("/login".equals(path) && "POST".equals(ex.getRequestMethod())) {
                ex.getResponseHeaders().add("Location", "/mfa");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else if ("/mfa".equals(path)) {
                mfaReached.set(true);
                send(ex, 200, "text/html", "<html><body>Enter your two-factor verification code from your authenticator app.</body></html>");
            } else if ("/member".equals(path)) {
                if (mfaReached.get()) {
                    postMfaMemberHits.incrementAndGet();
                }
                send(ex, 401, "text/html", "Unauthorized");
            } else {
                send(ex, 404, "text/html", "Not found");
            }
        });
        server.start();
        int port = server.getAddress().getPort();

        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        AuthConfig cfg = new AuthConfig();
        cfg.setAutoDiscoveryEnabled(true);
        cfg.setAutoRegisterEnabled(false);
        cfg.setUsername("alice");
        cfg.setPassword("secret");

        ScanResult res = engine.scan("http://127.0.0.1:" + port + "/", policy, cfg, ScanObserver.none(), () -> false);
        assertNotNull(res.getAuthSummary());
        assertEquals(AuthState.MFA_REQUIRED, res.getAuthSummary().getFinalState());
        assertEquals(0, postMfaMemberHits.get(), "Phase B must not run after MFA_REQUIRED");
    }

    @Test
    void autoDiscoveredScanTransitionsToSessionExpiredWhenSessionInvalidatesDuringPhaseB() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            String cookie = ex.getRequestHeaders().getFirst("Cookie");
            boolean authed = cookie != null && cookie.contains("sid=exp-ok");
            if ("/".equals(path)) {
                send(ex, 200, "text/html", "<html><body><a href='/login'>Login</a></body></html>");
            } else if ("/login".equals(path) && "GET".equals(ex.getRequestMethod())) {
                send(ex, 200, "text/html", "<form action='/login' method='post'><input name='username'><input type='password' name='password'></form>");
            } else if ("/login".equals(path) && "POST".equals(ex.getRequestMethod())) {
                ex.getResponseHeaders().add("Set-Cookie", "sid=exp-ok; Path=/");
                ex.getResponseHeaders().add("Location", "/app/home");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else if ("/app/home".equals(path)) {
                if (!authed) {
                    send(ex, 401, "text/html", "Unauthorized");
                    return;
                }
                send(ex, 200, "text/html", "<html><body>Welcome Dashboard Logout <a href='/app/expired'>Next</a></body></html>");
            } else if ("/app/expired".equals(path)) {
                ex.getResponseHeaders().add("Set-Cookie", "sid=deleted; Max-Age=0; Path=/");
                ex.getResponseHeaders().add("Location", "/login");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else {
                send(ex, 404, "text/html", "Not found");
            }
        });
        server.start();
        int port = server.getAddress().getPort();

        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        AuthConfig cfg = new AuthConfig();
        cfg.setAutoDiscoveryEnabled(true);
        cfg.setAutoRegisterEnabled(false);
        cfg.setUsername("alice");
        cfg.setPassword("secret");

        ScanResult res = engine.scan("http://127.0.0.1:" + port + "/", policy, cfg, ScanObserver.none(), () -> false);
        assertNotNull(res.getAuthSummary());
        assertEquals(AuthState.SESSION_EXPIRED, res.getAuthSummary().getFinalState());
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
