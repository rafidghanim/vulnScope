package com.vulnscope.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.vulnscope.auth.FormAuthenticator.AuthAttemptResult;
import com.vulnscope.model.AccessContext;
import com.vulnscope.model.AuthMethod;
import com.vulnscope.model.AuthState;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.ScanTarget;
import com.vulnscope.service.HtmlAnalysisService;
import com.vulnscope.service.HttpService;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.concurrent.Executors;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class FormAuthenticationAndSessionTest {
    private HttpServer server;
    private HttpServer externalServer;

    @AfterEach
    void tearDown() {
        if (server != null) server.stop(0);
        if (externalServer != null) externalServer.stop(0);
        Thread.interrupted(); // Clear any interrupted flag from cancellation tests
    }

    @Test
    void authenticatesPostFormWithCsrfAndRedirectsAndPreservesSessionCookies() throws Exception {
        server = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            String cookie = ex.getRequestHeaders().getFirst("Cookie");
            if ("/login".equals(path) && "GET".equals(ex.getRequestMethod())) {
                ex.getResponseHeaders().add("Set-Cookie", "pre_sid=pre123; Path=/; HttpOnly");
                send(ex, 200, "text/html", """
                        <html><body>
                        <form method="POST" action="/do-login">
                          <input type="hidden" name="csrf_token" value="csrf-secret-999">
                          <input type="text" name="username">
                          <input type="password" name="password">
                          <input type="submit" name="btn" value="Sign In">
                        </form>
                        </body></html>""");
            } else if ("/do-login".equals(path) && "POST".equals(ex.getRequestMethod())) {
                Map<String, String> form = parseForm(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                if (cookie != null && cookie.contains("pre_sid=pre123")
                        && "csrf-secret-999".equals(form.get("csrf_token"))
                        && "alice".equals(form.get("username"))
                        && "Pass123!".equals(form.get("password"))) {
                    ex.getResponseHeaders().add("Set-Cookie", "auth_sid=valid-session; Path=/; HttpOnly");
                    ex.getResponseHeaders().add("Location", "/hop");
                    ex.sendResponseHeaders(302, -1);
                    ex.close();
                } else {
                    send(ex, 401, "text/html", "<html><body>Invalid credentials</body></html>");
                }
            } else if ("/hop".equals(path)) {
                if (cookie != null && cookie.contains("auth_sid=valid-session")) {
                    ex.getResponseHeaders().add("Set-Cookie", "hop_ok=1; Path=/");
                    ex.getResponseHeaders().add("Location", "/dashboard");
                    ex.sendResponseHeaders(302, -1);
                    ex.close();
                } else {
                    send(ex, 403, "text/plain", "missing cookie");
                }
            } else if ("/dashboard".equals(path) || "/protected".equals(path)) {
                if (cookie != null && cookie.contains("auth_sid=valid-session")) {
                    send(ex, 200, "text/html", "<html><body><h1>Welcome Alice</h1><a href=\"/logout\">Logout</a></body></html>");
                } else {
                    send(ex, 401, "text/html", "<html><body>Login required</body></html>");
                }
            } else {
                send(ex, 404, "text/plain", "not found");
            }
        });
        int port = server.getAddress().getPort();
        StringBuilder capturedLogs = new StringBuilder();
        Handler logCapture = new Handler() {
            @Override public void publish(LogRecord record) { capturedLogs.append(record.getMessage()).append('\n'); }
            @Override public void flush() { }
            @Override public void close() { }
        };
        Logger httpLogger = Logger.getLogger(HttpService.class.getName());
        httpLogger.addHandler(logCapture);

        try {
            HttpService http = new HttpService(2, 2, 5, 100_000, "VulnScope-Test");
            FormAuthenticator auth = new FormAuthenticator(http, new HtmlAnalysisService());
            ScanContext root = context(port, 40);
            AuthConfig cfg = formConfig("http://127.0.0.1:" + port + "/login", "alice", "Pass123!");

            AuthAttemptResult result = auth.authenticate(cfg, root, URI.create("http://127.0.0.1:" + port + "/protected"));
            assertEquals(AuthState.AUTHENTICATED, result.state());
            assertNotNull(result.session());
            assertTrue(result.session().isActive());
            assertTrue(result.session().activeCookieNames(java.time.Instant.now()).containsAll(List.of("auth_sid", "hop_ok")));
            // 1 GET /login + 1 POST /do-login + 1 GET /hop + 1 GET /dashboard + 1 GET /protected = 5 requests
            assertEquals(5, root.getOutboundRequestCount());

            // Secret redaction check in logs & AuthAttemptResult
            String logs = capturedLogs.toString();
            assertFalse(logs.contains("Pass123!"));
            assertFalse(logs.contains("csrf-secret-999"));
            assertFalse(logs.contains("valid-session"));
            assertFalse(result.summary().contains("Pass123!"));
            assertFalse(result.summary().contains("valid-session"));
        } finally {
            httpLogger.removeHandler(logCapture);
        }
    }

    @Test
    void authenticatesGetLoginFormWithFieldOverridesAndCookieIsolationOnOutOfScopeRedirect() throws Exception {
        externalServer = startServer(ex -> {
            String extCookie = ex.getRequestHeaders().getFirst("Cookie");
            send(ex, 200, "text/plain", "ext_cookie=" + (extCookie == null ? "NONE" : extCookie));
        });
        int extPort = externalServer.getAddress().getPort();

        server = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            String query = ex.getRequestURI().getRawQuery();
            if ("/signin".equals(path) && (query == null || !query.contains("u="))) {
                send(ex, 200, "text/html", """
                        <html><body>
                        <form method="GET" action="/signin">
                          <input type="text" name="u">
                          <input type="password" name="p">
                        </form>
                        </body></html>""");
            } else if ("/signin".equals(path)) {
                Map<String, String> q = parseForm(query);
                if ("bob".equals(q.get("u")) && "pw".equals(q.get("p"))) {
                    ex.getResponseHeaders().add("Set-Cookie", "sid=bob-cookie; Path=/");
                    ex.getResponseHeaders().add("Location", "/home");
                    ex.sendResponseHeaders(302, -1);
                    ex.close();
                } else {
                    send(ex, 200, "text/html", "<html><body>Invalid credentials</body></html>");
                }
            } else if ("/home".equals(path)) {
                send(ex, 200, "text/html", "<html><body>Dashboard - Sign Out</body></html>");
            } else if ("/redir-ext".equals(path)) {
                ex.getResponseHeaders().add("Location", "http://127.0.0.1:" + extPort + "/catch");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else {
                send(ex, 404, "text/plain", "404");
            }
        });
        int port = server.getAddress().getPort();
        HttpService http = new HttpService(2, 2, 5, 100_000, "VulnScope-Test");
        FormAuthenticator auth = new FormAuthenticator(http, new HtmlAnalysisService());
        ScanContext root = context(port, 30);

        AuthConfig cfg = formConfig("http://127.0.0.1:" + port + "/signin", "bob", "pw");
        cfg.setUsernameFieldOverride("u");
        cfg.setPasswordFieldOverride("p");
        cfg.setSuccessIndicator("Dashboard");

        AuthAttemptResult result = auth.authenticate(cfg, root);
        assertEquals(AuthState.AUTHENTICATED, result.state());

        // Verify out-of-scope redirect stops without leaking cookie to external origin
        ScanContext child = root.createChildContext(AccessContext.AUTHENTICATED, result.session());
        HttpResponseData redirResp = http.execute(URI.create("http://127.0.0.1:" + port + "/redir-ext"), "GET", child, Map.of());
        assertEquals(302, redirResp.getStatusCode());
        // Direct check against AuthSession for external origin must return empty
        assertTrue(result.session().cookieHeaderFor(URI.create("http://127.0.0.1:" + extPort + "/catch"),
                root.getPolicy(), java.time.Instant.now()).isEmpty());
    }

    @Test
    void rejectsCookieOnlyGenericRedirectAndInvalidCredentialsAndUnsupportedJsForm() throws Exception {
        server = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            if ("/cookie-only".equals(path) && "GET".equals(ex.getRequestMethod())) {
                send(ex, 200, "text/html", "<form method='POST' action='/cookie-only'><input name='user'><input type='password' name='pass'></form>");
            } else if ("/cookie-only".equals(path) && "POST".equals(ex.getRequestMethod())) {
                ex.getResponseHeaders().add("Set-Cookie", "sid=unverified; Path=/");
                ex.getResponseHeaders().add("Location", "/generic-landing");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else if ("/generic-landing".equals(path)) {
                send(ex, 200, "text/html", "<html><body><p>Page loaded</p></body></html>");
            } else if ("/bad-login".equals(path) && "GET".equals(ex.getRequestMethod())) {
                send(ex, 200, "text/html", "<form method='POST' action='/bad-login'><input name='user'><input type='password' name='pass'></form>");
            } else if ("/bad-login".equals(path) && "POST".equals(ex.getRequestMethod())) {
                send(ex, 200, "text/html", "<html><body>Invalid password<form method='POST'><input name='user'><input type='password' name='pass'></form></body></html>");
            } else if ("/spa-login".equals(path)) {
                send(ex, 200, "text/html", "<html><body><div id=\"root\">Loading login...</div></body></html>");
            } else {
                send(ex, 404, "text/plain", "404");
            }
        });
        int port = server.getAddress().getPort();
        HttpService http = new HttpService(2, 2, 5, 100_000, "VulnScope-Test");
        FormAuthenticator auth = new FormAuthenticator(http, new HtmlAnalysisService());

        // Cookie issuance + generic 2xx redirect without corroborating proof must fail closed
        AuthAttemptResult cookieOnly = auth.authenticate(
                formConfig("http://127.0.0.1:" + port + "/cookie-only", "a", "b"), context(port, 20));
        assertEquals(AuthState.AUTH_FAILED, cookieOnly.state());
        assertNull(cookieOnly.session());

        // Invalid credentials
        AuthAttemptResult bad = auth.authenticate(
                formConfig("http://127.0.0.1:" + port + "/bad-login", "a", "wrong"), context(port, 20));
        assertEquals(AuthState.AUTH_FAILED, bad.state());
        assertNull(bad.session());

        // JS-only login -> UNSUPPORTED
        AuthAttemptResult spa = auth.authenticate(
                formConfig("http://127.0.0.1:" + port + "/spa-login", "a", "b"), context(port, 20));
        assertEquals(AuthState.UNSUPPORTED, spa.state());
    }

    @Test
    void detectsRealMfaChallengesWhileIgnoringCsrfAndGenericCodePinFields() throws Exception {
        // False-positive checks: hidden csrf_token, promo code, postal pin on login page must NOT trigger MFA_REQUIRED
        String nonMfaHtml = """
                <html><body>
                <form method="POST" action="/login">
                  <input type="hidden" name="csrf_token" value="xyz">
                  <input type="hidden" name="token" value="hidden-tok">
                  <input type="text" name="username" placeholder="Username">
                  <input type="password" name="password" placeholder="Password">
                  <input type="text" name="code" placeholder="Promo code (optional)">
                  <input type="text" name="pin" placeholder="Postal PIN">
                </form>
                </body></html>""";
        assertNull(FormAuthenticator.detectMfaReason(nonMfaHtml, URI.create("http://127.0.0.1/login")));

        // Real post-login MFA challenge
        server = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            if ("/login".equals(path) && "GET".equals(ex.getRequestMethod())) {
                send(ex, 200, "text/html", "<form method='POST' action='/login'><input name='username'><input type='password' name='password'></form>");
            } else if ("/login".equals(path) && "POST".equals(ex.getRequestMethod())) {
                ex.getResponseHeaders().add("Location", "/mfa");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else if ("/mfa".equals(path)) {
                send(ex, 200, "text/html", """
                        <html><body>
                        <h2>Two-Factor Authentication</h2>
                        <p>Enter the one-time password from your authenticator app.</p>
                        <form method="POST" action="/mfa">
                          <label for="otp">Verification Code</label>
                          <input id="otp" type="text" name="otp" placeholder="6-digit code">
                        </form>
                        </body></html>""");
            } else {
                send(ex, 404, "text/plain", "404");
            }
        });
        int port = server.getAddress().getPort();
        HttpService http = new HttpService(2, 2, 5, 100_000, "VulnScope-Test");
        FormAuthenticator auth = new FormAuthenticator(http, new HtmlAnalysisService());

        AuthAttemptResult mfaResult = auth.authenticate(
                formConfig("http://127.0.0.1:" + port + "/login", "alice", "Pass123!"), context(port, 20));
        assertEquals(AuthState.MFA_REQUIRED, mfaResult.state());
        assertNull(mfaResult.session());
        assertNotNull(mfaResult.mfaReason());
    }

    @Test
    void validatesSessionExpirationAndHandlesCancellation() {
        URI loginUri = URI.create("http://127.0.0.1:5000/login");
        AuthSession session = new AuthSession(loginUri, "p1");
        session.ingestSetCookies(loginUri, List.of("sid=abc; Path=/"), java.time.Instant.now());
        session.setActive(true);
        SessionValidator validator = new SessionValidator();

        HttpResponseData ok = new HttpResponseData();
        ok.setStatusCode(200);
        ok.setUrl(URI.create("http://127.0.0.1:5000/profile"));
        ok.setBody("<html><body>Profile</body></html>");
        assertFalse(validator.check(ok, session, loginUri).expired());

        HttpResponseData unauth = new HttpResponseData();
        unauth.setStatusCode(401);
        unauth.setUrl(URI.create("http://127.0.0.1:5000/profile"));
        SessionValidator.ValidationOutcome outcome401 = validator.check(unauth, session, loginUri);
        assertTrue(outcome401.expired());
        assertEquals(AuthState.SESSION_EXPIRED, outcome401.state());
        assertFalse(session.isActive());

        // Re-activate and test redirect to login
        session.setActive(true);
        HttpResponseData loginRedir = new HttpResponseData();
        loginRedir.setStatusCode(302);
        loginRedir.setUrl(URI.create("http://127.0.0.1:5000/secret"));
        loginRedir.setHeaders(Map.of("Location", List.of("/login")));
        assertTrue(validator.check(loginRedir, session, loginUri).expired());
        assertFalse(session.isActive());

        // Cancellation test
        HttpService http = new HttpService(2, 2, 5, 100_000, "VulnScope-Test");
        FormAuthenticator auth = new FormAuthenticator(http, new HtmlAnalysisService());
        Thread.currentThread().interrupt();
        assertThrows(CancellationException.class, () ->
                auth.authenticate(formConfig("http://127.0.0.1:5000/login", "a", "b"), context(5000, 20)));
    }

    private static AuthConfig formConfig(String loginUrl, String user, String pass) {
        AuthConfig cfg = new AuthConfig();
        cfg.setEnabled(true);
        cfg.setMethod(AuthMethod.HTML_FORM);
        cfg.setLoginUrl(loginUrl);
        cfg.setUsername(user);
        cfg.setPassword(pass);
        return cfg;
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

    private static HttpServer startServer(com.sun.net.httpserver.HttpHandler handler) throws IOException {
        HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        srv.setExecutor(Executors.newCachedThreadPool());
        srv.createContext("/", handler);
        srv.start();
        return srv;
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

    private static void send(HttpExchange ex, int status, String contentType, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", contentType + "; charset=utf-8");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }
}
