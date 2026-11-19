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
import com.vulnscope.injection.ParameterTargetExtractor;
import com.vulnscope.model.AccessContext;
import com.vulnscope.model.AuthMethod;
import com.vulnscope.model.AuthState;
import com.vulnscope.model.AuthSummary;
import com.vulnscope.model.EndpointAuthClassification;
import com.vulnscope.model.Finding;
import com.vulnscope.model.FormInfo;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.ScanResult;
import com.vulnscope.model.VerificationStatus;
import com.vulnscope.service.FindingEngine;
import com.vulnscope.service.ScanEngine;
import com.vulnscope.service.ScanObserver;
import com.vulnscope.service.ServiceRegistry;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class AuthenticatedScanIntegrationTest {
    private HttpServer server;

    @AfterEach
    void tearDown() {
        if (server != null) server.stop(0);
    }

    @Test
    void runsFullTwoPhaseAuthenticatedScanClassifiesEndpointsAndPreservesSessionDuringVerification() throws Exception {
        AtomicInteger destructivePostCount = new AtomicInteger();
        server = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            String query = ex.getRequestURI().getRawQuery();
            String cookie = ex.getRequestHeaders().getFirst("Cookie");
            boolean authed = cookie != null && cookie.contains("sid=auth-ok");

            if ("/".equals(path)) {
                send(ex, 200, "text/html", """
                        <html><body>
                          <a href="/public-info">Public</a>
                          <a href="/login">Login</a>
                          <a href="/app/secret-panel">Secret Panel</a>
                        </body></html>""");
            } else if ("/public-info".equals(path)) {
                send(ex, 200, "text/html", "<html><body>Public information page</body></html>");
            } else if ("/login".equals(path) && "GET".equals(ex.getRequestMethod())) {
                send(ex, 200, "text/html", """
                        <html><body><form method="POST" action="/login">
                          <input type="hidden" name="csrf_token" value="tok123">
                          <input type="text" name="username">
                          <input type="password" name="password">
                        </form></body></html>""");
            } else if ("/login".equals(path) && "POST".equals(ex.getRequestMethod())) {
                Map<String, String> form = parseForm(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                if ("tok123".equals(form.get("csrf_token")) && "alice".equals(form.get("username")) && "Secret!".equals(form.get("password"))) {
                    ex.getResponseHeaders().add("Set-Cookie", "sid=auth-ok; Path=/; HttpOnly");
                    ex.getResponseHeaders().add("Location", "/app/dashboard");
                    ex.sendResponseHeaders(302, -1);
                    ex.close();
                } else {
                    send(ex, 401, "text/html", "<html><body>Invalid credentials</body></html>");
                }
            } else if ("/app/dashboard".equals(path)) {
                if (!authed) {
                    ex.getResponseHeaders().add("Location", "/login");
                    ex.sendResponseHeaders(302, -1);
                    ex.close();
                    return;
                }
                send(ex, 200, "text/html", """
                        <html><body>
                          <h1>Dashboard - Logout</h1>
                          <a href="/app/secret-panel">Secret Panel</a>
                          <a href="/app/restricted-401">Restricted</a>
                          <a href="/app/ssti?name=alice">SSTI</a>
                          <a href="/app/xss?q=hi">XSS</a>
                          <form method="POST" action="/app/checkout"><input name="amount" value="100"></form>
                          <form method="POST" action="/app/order/cancel"><input name="orderId" value="55"></form>
                        </body></html>""");
            } else if ("/app/secret-panel".equals(path)) {
                if (!authed) { send(ex, 401, "text/html", "<html><body>Unauthorized</body></html>"); return; }
                send(ex, 200, "text/html", "<html><body>Secret Admin Panel</body></html>");
            } else if ("/app/restricted-401".equals(path)) {
                // Endpoint-level 401 even when authenticated: must NOT abort global session!
                send(ex, 401, "text/html", "<html><body>Insufficient privileges for this resource</body></html>");
            } else if ("/app/ssti".equals(path)) {
                if (!authed) { send(ex, 401, "text/html", "<html><body>Unauthorized</body></html>"); return; }
                String name = queryValue(query, "name");
                String out = name.contains("7*7") ? "49" : (name.contains("7*191") ? "1337" : htmlEscape(name));
                send(ex, 200, "text/html", "<html><body>Hello " + out + "</body></html>");
            } else if ("/app/xss".equals(path)) {
                if (!authed) { send(ex, 401, "text/html", "<html><body>Unauthorized</body></html>"); return; }
                String q = queryValue(query, "q");
                send(ex, 200, "text/html", "<html><body><div title=\"" + q + "\">ok</div></body></html>");
            } else if ("/app/checkout".equals(path) || "/app/order/cancel".equals(path)) {
                destructivePostCount.incrementAndGet();
                send(ex, 200, "text/plain", "should never be called");
            } else {
                send(ex, 404, "text/plain", "404");
            }
        });
        int port = server.getAddress().getPort();
        ScanEngine engine = new ServiceRegistry().getScanEngine();

        // 1. Anonymous baseline scan still works with AuthSummary == null
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        policy.setMaxRequests(180);
        policy.setSafePostVerification(true);
        ScanResult anonOnly = engine.scan("http://127.0.0.1:" + port + "/", policy, ScanObserver.none(), () -> false);
        assertNull(anonOnly.getAuthSummary());
        assertTrue(anonOnly.getFindings().stream().allMatch(f -> f.getAccessContext() == AccessContext.GUEST));
        assertFalse(anonOnly.getFindings().stream().anyMatch(f -> "VULNSCOPE-SSTI-001".equals(f.getDefinitionId())));

        // 2. Full two-phase authenticated scan
        AuthConfig cfg = new AuthConfig();
        cfg.setEnabled(true);
        cfg.setMethod(AuthMethod.HTML_FORM);
        cfg.setLoginUrl("http://127.0.0.1:" + port + "/login");
        cfg.setUsername("alice");
        cfg.setPassword("Secret!");
        cfg.setRoleLabel("member");

        ScanResult authScan = engine.scan("http://127.0.0.1:" + port + "/", policy, cfg, ScanObserver.none(), () -> false);
        AuthSummary summary = authScan.getAuthSummary();
        assertNotNull(summary);
        assertEquals(AuthState.AUTHENTICATED, summary.getFinalState());
        assertTrue(authScan.getRequestCount() <= 180);
        assertTrue(summary.getAnonymousRequestsUsed() > 0);
        assertTrue(summary.getAuthRequestsUsed() > 0);
        assertTrue(summary.getAuthenticatedScanRequestsUsed() > 0);

        // Secret cleanup after scan
        assertEquals(0, cfg.getPassword().length);
        assertNull(cfg.getUsername());

        // Destructive forms never submitted
        assertEquals(0, destructivePostCount.get());

        // Endpoint classifications verified
        assertTrue(authScan.getEndpoints().stream().anyMatch(ep -> ep.getUri().getPath().equals("/public-info")
                && ep.getAuthClassification() == EndpointAuthClassification.PUBLIC));
        assertTrue(authScan.getEndpoints().stream().anyMatch(ep -> ep.getUri().getPath().equals("/app/secret-panel")
                && ep.getAccessContext() == AccessContext.AUTHENTICATED
                && ep.getAuthClassification() == EndpointAuthClassification.AUTHENTICATED_ONLY));

        // Authenticated SSTI & XSS (verified in attribute context preserving cookie!)
        assertTrue(authScan.getFindings().stream().anyMatch(f -> "VULNSCOPE-SSTI-001".equals(f.getDefinitionId())
                && f.getAccessContext() == AccessContext.AUTHENTICATED
                && f.getVerificationStatus() == VerificationStatus.VERIFIED));
        assertTrue(authScan.getFindings().stream().anyMatch(f -> "VULNSCOPE-REFLECT-001".equals(f.getDefinitionId())
                && f.getAccessContext() == AccessContext.AUTHENTICATED
                && f.getEndpoint().contains("/app/xss")
                && f.getVerificationStatus() == VerificationStatus.VERIFIED));
    }

    @Test
    void handlesSessionExpirationWithoutAnonymousFallbackAndPreservesPriorFindings() throws Exception {
        server = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            String cookie = ex.getRequestHeaders().getFirst("Cookie");
            boolean authed = cookie != null && cookie.contains("sid=valid");
            if ("/".equals(path)) {
                send(ex, 200, "text/html", "<a href='/login'>Login</a>");
            } else if ("/login".equals(path) && "GET".equals(ex.getRequestMethod())) {
                send(ex, 200, "text/html", "<form method='POST' action='/login'><input name='u'><input type='password' name='p'></form>");
            } else if ("/login".equals(path) && "POST".equals(ex.getRequestMethod())) {
                ex.getResponseHeaders().add("Set-Cookie", "sid=valid; Path=/");
                ex.getResponseHeaders().add("Location", "/app/home");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else if ("/app/home".equals(path)) {
                if (!authed) { send(ex, 401, "text/html", "login"); return; }
                send(ex, 200, "text/html", """
                        <html><body>Welcome Logout
                          <a href='/app/expired'>Next</a>
                          <a href='/app/never-reached'>Never Reached</a>
                        </body></html>""");
            } else if ("/app/expired".equals(path)) {
                // Server invalidates session and redirects to /login
                ex.getResponseHeaders().add("Set-Cookie", "sid=deleted; Max-Age=0; Path=/");
                ex.getResponseHeaders().add("Location", "/login");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else {
                send(ex, 200, "text/html", "ok");
            }
        });
        int port = server.getAddress().getPort();
        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        policy.setMaxRequests(100);

        AuthConfig cfg = new AuthConfig();
        cfg.setEnabled(true);
        cfg.setMethod(AuthMethod.HTML_FORM);
        cfg.setLoginUrl("http://127.0.0.1:" + port + "/login");
        cfg.setUsername("alice");
        cfg.setPassword("pw");

        ScanResult res = engine.scan("http://127.0.0.1:" + port + "/", policy, cfg, ScanObserver.none(), () -> false);
        assertNotNull(res.getAuthSummary());
        assertEquals(AuthState.SESSION_EXPIRED, res.getAuthSummary().getFinalState());
        assertTrue(res.getAuthSummary().getSessionExpirationEvents() >= 1);
        assertFalse(res.getFindings().isEmpty()); // Anonymous findings preserved
        assertTrue(res.getAuthSummary().getUntestedRoutes().stream().anyMatch(r -> r.contains("/app/never-reached")));
    }

    @Test
    void deduplicatesFindingsByAccessContextAndCancelsCleanlyClearingSecrets() throws Exception {
        FindingEngine fe = new FindingEngine();
        Finding anon = new Finding();
        anon.setDefinitionId("VULNSCOPE-HEADER-001");
        anon.setEndpoint("http://127.0.0.1/app");
        anon.setParameter("p");
        anon.setAccessContext(AccessContext.GUEST);

        Finding auth = new Finding();
        auth.setDefinitionId("VULNSCOPE-HEADER-001");
        auth.setEndpoint("http://127.0.0.1/app");
        auth.setParameter("p");
        auth.setAccessContext(AccessContext.AUTHENTICATED);

        assertEquals(2, fe.deduplicateAndPrioritize(List.of(anon, auth)).size());

        // Destructive form check in ParameterTargetExtractor
        ScanContext ctx = new ScanContext();
        ctx.getVerificationConfig().setSafePostVerificationEnabled(true);
        FormInfo billingForm = new FormInfo();
        billingForm.setAction(URI.create("http://127.0.0.1/billing/pay"));
        billingForm.setMethod("POST");
        billingForm.setInputs(Map.of("amount", "text"));
        ctx.setForms(List.of(billingForm));
        assertTrue(ParameterTargetExtractor.extract(ctx).isEmpty());

        // Cancellation cleans up AuthConfig secrets
        server = startServer(ex -> send(ex, 200, "text/html", "<html><body>ok</body></html>"));
        int port = server.getAddress().getPort();
        ScanEngine engine = new ServiceRegistry().getScanEngine();
        AuthConfig cfg = new AuthConfig();
        cfg.setEnabled(true);
        cfg.setLoginUrl("http://127.0.0.1:" + port + "/login");
        cfg.setUsername("alice");
        cfg.setPassword("SecretCancel!");
        assertThrows(ScanException.class, () ->
                engine.scan("http://127.0.0.1:" + port + "/", ScanPolicy.safeDefaults(), cfg, ScanObserver.none(), () -> true));
        assertEquals(0, cfg.getPassword().length);
        assertNull(cfg.getUsername());
    }

    @Test
    void noFollowProbesPreserveSessionCookiesIngestSetCookieAndIsolateOrigins() throws Exception {
        java.util.List<String> receivedCookies = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        server = startServer(ex -> {
            receivedCookies.add(ex.getRequestHeaders().getFirst("Cookie"));
            ex.getResponseHeaders().add("Set-Cookie", "hop_nf=1; Path=/");
            ex.getResponseHeaders().add("Location", "/after");
            ex.sendResponseHeaders(302, -1);
            ex.close();
        });
        int port = server.getAddress().getPort();
        com.vulnscope.service.HttpService http = new com.vulnscope.service.HttpService(2, 2, 5, 100_000, "VulnScope-Test");
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        policy.setMaxRequests(10);

        ScanContext root = new ScanContext();
        root.setPolicy(policy);
        root.setTarget(new com.vulnscope.model.ScanTarget("http://127.0.0.1:" + port + "/"));

        URI base = URI.create("http://127.0.0.1:" + port + "/");
        AuthSession session = new AuthSession(base, "p1");
        session.ingestSetCookies(base, List.of("sid=nf-secret; Path=/"), java.time.Instant.now());
        session.setActive(true);
        ScanContext authCtx = root.createChildContext(AccessContext.AUTHENTICATED, session);

        var resp = com.vulnscope.injection.ProbeExecutor.executeGetNoFollow(
                http, URI.create("http://127.0.0.1:" + port + "/redir?next=https://evil.example"), authCtx, policy);
        assertEquals(302, resp.getStatusCode());
        assertEquals("/after", resp.firstHeader("Location"));
        assertEquals(1, root.getOutboundRequestCount());
        assertEquals("sid=nf-secret", receivedCookies.getFirst());
        assertTrue(session.activeCookieNames(java.time.Instant.now()).contains("hop_nf"));

        // Anonymous no-follow request must not acquire or send session cookies
        com.vulnscope.injection.ProbeExecutor.executeGetNoFollow(
                http, URI.create("http://127.0.0.1:" + port + "/anon-redir"), root, policy);
        assertNull(receivedCookies.get(1));
        assertNull(root.getAuthSession());

        // Out-of-scope no-follow request must never receive authenticated cookies
        HttpServer other = startServer(ex -> {
            receivedCookies.add("EXT:" + ex.getRequestHeaders().getFirst("Cookie"));
            send(ex, 200, "text/plain", "ext");
        });
        try {
            int extPort = other.getAddress().getPort();
            com.vulnscope.injection.ProbeExecutor.executeGetNoFollow(
                    http, URI.create("http://127.0.0.1:" + extPort + "/catch"), authCtx, policy);
            assertEquals("EXT:null", receivedCookies.getLast());
        } finally {
            other.stop(0);
        }
    }

    @Test
    void refinesDestructiveFormExclusionForBenignAndDangerousForms() {
        ScanContext ctx = new ScanContext();
        ctx.getVerificationConfig().setSafePostVerificationEnabled(true);

        // Allowed: GET /orders, GET /orders/123, POST /search?order=recent, POST /products/filter
        com.vulnscope.model.Endpoint getOrders = new com.vulnscope.model.Endpoint(URI.create("http://127.0.0.1/orders?sort=asc"), "GET", 1, com.vulnscope.model.EndpointSource.LINK, null);
        getOrders.setParameters(java.util.Set.of("sort"));
        com.vulnscope.model.Endpoint getOrderId = new com.vulnscope.model.Endpoint(URI.create("http://127.0.0.1/orders/123?view=detail"), "GET", 1, com.vulnscope.model.EndpointSource.LINK, null);
        getOrderId.setParameters(java.util.Set.of("view"));
        ctx.setEndpoints(List.of(getOrders, getOrderId));

        FormInfo postSearch = form("http://127.0.0.1/search", Map.of("q", "text", "order", "text"), Map.of("order", "recent"));
        FormInfo postFilter = form("http://127.0.0.1/products/filter", Map.of("category", "text"), Map.of("category", "electronics"));

        // Excluded: POST /checkout, POST /orders/cancel, POST /account/delete, POST /admin/users/grant
        FormInfo postCheckout = form("http://127.0.0.1/checkout", Map.of("amount", "text"), Map.of());
        FormInfo postCancel = form("http://127.0.0.1/orders/cancel", Map.of("id", "text"), Map.of());
        FormInfo postDelete = form("http://127.0.0.1/account/delete", Map.of("confirm", "text"), Map.of());
        FormInfo postAdminGrant = form("http://127.0.0.1/admin/users/grant", Map.of("role", "text"), Map.of());

        ctx.setForms(List.of(postSearch, postFilter, postCheckout, postCancel, postDelete, postAdminGrant));
        List<com.vulnscope.injection.InjectionTarget> targets = ParameterTargetExtractor.extract(ctx);

        assertTrue(targets.stream().anyMatch(t -> t.uri().getPath().equals("/orders")));
        assertTrue(targets.stream().anyMatch(t -> t.uri().getPath().equals("/orders/123")));
        assertTrue(targets.stream().anyMatch(t -> t.uri().getPath().equals("/search") && "order".equals(t.targetParameter())));
        assertTrue(targets.stream().anyMatch(t -> t.uri().getPath().equals("/products/filter")));

        assertFalse(targets.stream().anyMatch(t -> t.uri().getPath().equals("/checkout")));
        assertFalse(targets.stream().anyMatch(t -> t.uri().getPath().equals("/orders/cancel")));
        assertFalse(targets.stream().anyMatch(t -> t.uri().getPath().equals("/account/delete")));
        assertFalse(targets.stream().anyMatch(t -> t.uri().getPath().equals("/admin/users/grant")));
    }

    @Test
    void verifiesAuthenticatedOpenRedirectSqli403WithoutExpiryAndMidPhaseBExpiration() throws Exception {
        java.util.List<String> secretPanelCookies = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        java.util.List<String> redirectProbeCookies = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        java.util.concurrent.atomic.AtomicBoolean expireSessionMidScan = new java.util.concurrent.atomic.AtomicBoolean(false);

        server = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            String query = ex.getRequestURI().getRawQuery();
            String cookie = ex.getRequestHeaders().getFirst("Cookie");
            boolean authed = cookie != null && cookie.contains("sid=auth2") && !expireSessionMidScan.get();

            if ("/".equals(path)) {
                send(ex, 200, "text/html", "<a href='/login'>Login</a><a href='/app/only-auth'>OnlyAuth</a>");
            } else if ("/login".equals(path) && "GET".equals(ex.getRequestMethod())) {
                send(ex, 200, "text/html", "<form method='POST' action='/login'><input name='u'><input type='password' name='p'></form>");
            } else if ("/login".equals(path) && "POST".equals(ex.getRequestMethod())) {
                ex.getResponseHeaders().add("Set-Cookie", "sid=auth2; Path=/");
                ex.getResponseHeaders().add("Location", "/app/home");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else if ("/app/home".equals(path)) {
                if (!authed) {
                    ex.getResponseHeaders().add("Location", "/login");
                    ex.sendResponseHeaders(302, -1);
                    ex.close();
                    return;
                }
                send(ex, 200, "text/html", """
                        <html><body>Welcome Logout
                          <a href='/app/redir?next=/app/home'>Redirect</a>
                          <a href='/app/sqli?id=1'>SQLi</a>
                          <a href='/app/protected-403'>Forbidden</a>
                          <a href='/app/only-auth'>OnlyAuth</a>
                        </body></html>""");
            } else if ("/app/only-auth".equals(path)) {
                secretPanelCookies.add(cookie == null ? "NONE" : cookie);
                if (!authed) { send(ex, 401, "text/html", "denied"); return; }
                send(ex, 200, "text/html", "<html><body>Only Auth Content</body></html>");
            } else if ("/app/protected-403".equals(path)) {
                send(ex, 403, "text/html", "<html><body>Forbidden resource</body></html>");
            } else if ("/app/redir".equals(path)) {
                redirectProbeCookies.add(cookie == null ? "NONE" : cookie);
                if (!authed) { send(ex, 401, "text/html", "denied"); return; }
                String next = queryValue(query, "next");
                ex.getResponseHeaders().add("Location", next);
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else if ("/app/sqli".equals(path)) {
                if (!authed) { send(ex, 401, "text/html", "denied"); return; }
                String id = queryValue(query, "id");
                long qCount = id.chars().filter(c -> c == '\'').count();
                if (qCount % 2 == 1) {
                    send(ex, 500, "text/html", "<html><body>sqlite3.OperationalError: near \"'\": syntax error</body></html>");
                } else {
                    send(ex, 200, "text/html", "<html><body>Row " + htmlEscape(id) + "</body></html>");
                }
            } else {
                send(ex, 404, "text/plain", "404");
            }
        });
        int port = server.getAddress().getPort();
        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        policy.setMaxRequests(180);

        AuthConfig cfg = new AuthConfig();
        cfg.setEnabled(true);
        cfg.setMethod(AuthMethod.HTML_FORM);
        cfg.setLoginUrl("http://127.0.0.1:" + port + "/login");
        cfg.setUsername("alice");
        cfg.setPassword("pw");

        ScanResult res = engine.scan("http://127.0.0.1:" + port + "/", policy, cfg, ScanObserver.none(), () -> false);
        assertEquals(AuthState.AUTHENTICATED, res.getAuthSummary().getFinalState());

        // Anonymous classification probe on /app/only-auth must carry NO cookie, while auth fetch did
        assertTrue(secretPanelCookies.contains("NONE"));
        assertTrue(secretPanelCookies.stream().anyMatch(c -> c.contains("sid=auth2")));

        // Authenticated Open Redirect probed AND verified with session cookie!
        assertTrue(redirectProbeCookies.stream().anyMatch(c -> c.contains("sid=auth2")));
        assertTrue(res.getFindings().stream().anyMatch(f -> "VULNSCOPE-REDIRECT-001".equals(f.getDefinitionId())
                && f.getAccessContext() == AccessContext.AUTHENTICATED
                && f.getVerificationStatus() == VerificationStatus.VERIFIED));

        // Authenticated SQLi probed & verified
        assertTrue(res.getFindings().stream().anyMatch(f -> "VULNSCOPE-SQLI-001".equals(f.getDefinitionId())
                && f.getAccessContext() == AccessContext.AUTHENTICATED
                && f.getVerificationStatus() == VerificationStatus.VERIFIED));

        // Mid-Phase B expiration without cookie deletion: protected check fails after module execution
        expireSessionMidScan.set(false);
        java.util.concurrent.atomic.AtomicInteger onlyAuthHits = new java.util.concurrent.atomic.AtomicInteger();
        HttpServer midExpireServer = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            String query = ex.getRequestURI().getRawQuery();
            String cookie = ex.getRequestHeaders().getFirst("Cookie");
            boolean hasSid = cookie != null && cookie.contains("sid=m2");
            if ("/".equals(path)) {
                send(ex, 200, "text/html", "<a href='/login'>Login</a><a href='/app/check'>Check</a>");
            } else if ("/login".equals(path) && "GET".equals(ex.getRequestMethod())) {
                send(ex, 200, "text/html", "<form method='POST' action='/login'><input name='u'><input type='password' name='p'></form>");
            } else if ("/login".equals(path) && "POST".equals(ex.getRequestMethod())) {
                ex.getResponseHeaders().add("Set-Cookie", "sid=m2; Path=/");
                ex.getResponseHeaders().add("Location", "/app/home");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else if ("/app/check".equals(path)) {
                if (!hasSid) { send(ex, 401, "text/html", "denied"); return; }
                // 1st hit: auth validation; 2nd hit: Phase B crawl; 3rd hit (post-module health check): expired without deleting cookie!
                if (onlyAuthHits.incrementAndGet() >= 3) {
                    ex.getResponseHeaders().add("Location", "/login");
                    ex.sendResponseHeaders(302, -1);
                    ex.close();
                } else {
                    send(ex, 200, "text/html", "<html><body>Check OK</body></html>");
                }
            } else if ("/app/home".equals(path)) {
                if (!hasSid) { send(ex, 401, "text/html", "denied"); return; }
                send(ex, 200, "text/html", "<html><body>Welcome Logout <a href='/app/xss?q=1'>XSS</a></body></html>");
            } else if ("/app/xss".equals(path)) {
                if (!hasSid) { send(ex, 401, "text/html", "denied"); return; }
                send(ex, 200, "text/html", "<html><body><div title=\"" + queryValue(query, "q") + "\">ok</div></body></html>");
            } else {
                send(ex, 404, "text/plain", "404");
            }
        });
        try {
            int mPort = midExpireServer.getAddress().getPort();
            AuthConfig mCfg = new AuthConfig();
            mCfg.setEnabled(true);
            mCfg.setMethod(AuthMethod.HTML_FORM);
            mCfg.setLoginUrl("http://127.0.0.1:" + mPort + "/login");
            mCfg.setUsername("alice");
            mCfg.setPassword("pw");
            ScanResult mRes = engine.scan("http://127.0.0.1:" + mPort + "/", policy, mCfg, ScanObserver.none(), () -> false);
            assertEquals(AuthState.SESSION_EXPIRED, mRes.getAuthSummary().getFinalState());
            assertTrue(mRes.getAuthSummary().getSessionExpirationEvents() >= 1);
            // Authenticated XSS finding collected before post-module check is preserved, and its endpoint is recorded as untested for verification
            assertTrue(mRes.getFindings().stream().anyMatch(f -> "VULNSCOPE-REFLECT-001".equals(f.getDefinitionId())
                    && f.getAccessContext() == AccessContext.AUTHENTICATED));
            assertTrue(mRes.getAuthSummary().getUntestedRoutes().stream().anyMatch(r -> r.contains("/app/xss")));
        } finally {
            midExpireServer.stop(0);
        }
    }

    @Test
    void retainsAuthenticatedDiscoveredClassificationWhenBudgetIsExhausted() throws Exception {
        java.util.concurrent.atomic.AtomicInteger anonClassificationHits = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicInteger authFetchHits = new java.util.concurrent.atomic.AtomicInteger();
        server = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            String cookie = ex.getRequestHeaders().getFirst("Cookie");
            boolean authed = cookie != null && cookie.contains("sid=b1");
            if ("/".equals(path)) {
                send(ex, 200, "text/html", "<a href='/login'>Login</a>");
            } else if ("/login".equals(path) && "GET".equals(ex.getRequestMethod())) {
                send(ex, 200, "text/html", "<form method='POST' action='/login'><input name='u'><input type='password' name='p'></form>");
            } else if ("/login".equals(path) && "POST".equals(ex.getRequestMethod())) {
                ex.getResponseHeaders().add("Set-Cookie", "sid=b1; Path=/");
                ex.getResponseHeaders().add("Location", "/app/home");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else if ("/app/home".equals(path)) {
                if (!authed) { send(ex, 401, "text/html", "denied"); return; }
                StringBuilder links = new StringBuilder("<html><body>Welcome Logout <a href='/app/budget-target'>Target</a>");
                for (int i = 1; i <= 15; i++) {
                    links.append("<a href='/app/pad-").append(i).append("'>Pad").append(i).append("</a>");
                }
                links.append("</body></html>");
                send(ex, 200, "text/html", links.toString());
            } else if ("/app/budget-target".equals(path) || path.startsWith("/app/pad-")) {
                if (!authed) {
                    anonClassificationHits.incrementAndGet();
                    send(ex, 401, "text/html", "denied");
                    return;
                }
                if ("/app/budget-target".equals(path)) {
                    authFetchHits.incrementAndGet();
                }
                send(ex, 200, "text/html", "<html><body>Authenticated page</body></html>");
            } else {
                send(ex, 404, "text/plain", "404");
            }
        });
        int port = server.getAddress().getPort();
        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        policy.setMaxRequests(45); // reserve=10, discovery cap=35 exhausted during Phase B crawl before classification

        AuthConfig cfg = new AuthConfig();
        cfg.setEnabled(true);
        cfg.setMethod(AuthMethod.HTML_FORM);
        cfg.setLoginUrl("http://127.0.0.1:" + port + "/login");
        cfg.setUsername("alice");
        cfg.setPassword("pw");

        ScanResult res = engine.scan("http://127.0.0.1:" + port + "/", policy, cfg, ScanObserver.none(), () -> false);
        assertEquals(AuthState.AUTHENTICATED, res.getAuthSummary().getFinalState());
        assertTrue(res.getRequestCount() <= 45);
        assertEquals(1, authFetchHits.get());
        assertEquals(0, anonClassificationHits.get());
        assertFalse(res.getFindings().isEmpty());

        var targetEp = res.getEndpoints().stream()
                .filter(ep -> ep.getAccessContext() == AccessContext.AUTHENTICATED
                        && ep.getUri() != null && "/app/budget-target".equals(ep.getUri().getPath()))
                .findFirst()
                .orElseThrow();
        assertEquals(200, targetEp.getStatusCode());
        assertEquals(EndpointAuthClassification.AUTHENTICATED_DISCOVERED, targetEp.getAuthClassification());
    }

    private static FormInfo form(String action, Map<String, String> inputs, Map<String, String> defaults) {
        FormInfo f = new FormInfo();
        f.setAction(URI.create(action));
        f.setMethod("POST");
        f.setInputs(inputs);
        f.setDefaultValues(defaults);
        return f;
    }

    @Test
    void auditsAuthenticatedOnlyRoutesWithPassiveAndActivePhaseBModules() throws Exception {
        server = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            String cookie = ex.getRequestHeaders().getFirst("Cookie");
            boolean authed = cookie != null && cookie.contains("sid=phaseb-ok");
            if ("/".equals(path)) {
                ex.getResponseHeaders().add("Content-Security-Policy", "default-src 'self'");
                ex.getResponseHeaders().add("X-Frame-Options", "DENY");
                ex.getResponseHeaders().add("X-Content-Type-Options", "nosniff");
                send(ex, 200, "text/html", authed
                        ? "<html><body>Welcome <a href='/auth-only/debug'>Debug</a> Logout</body></html>"
                        : "<html><body><a href='/login'>Login</a></body></html>");
            } else if ("/login".equals(path) && "GET".equals(ex.getRequestMethod())) {
                send(ex, 200, "text/html", "<form method='post' action='/login'><input name='u'><input type='password' name='p'></form>");
            } else if ("/login".equals(path) && "POST".equals(ex.getRequestMethod())) {
                ex.getResponseHeaders().add("Set-Cookie", "sid=phaseb-ok; Path=/");
                ex.getResponseHeaders().add("Location", "/");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else if ("/auth-only/debug".equals(path)) {
                if (!authed) { send(ex, 401, "text/html", "Unauthorized"); return; }
                // Missing CSP on authenticated-only route + HTML debug comment
                send(ex, 200, "text/html", "<html><body><!-- debug endpoint internal admin -->Debug Console Logout</body></html>");
            } else {
                send(ex, 404, "text/html", "Not found");
            }
        });
        int port = server.getAddress().getPort();
        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        policy.setMaxRequests(120);

        AuthConfig cfg = new AuthConfig();
        cfg.setEnabled(true);
        cfg.setMethod(AuthMethod.HTML_FORM);
        cfg.setLoginUrl("http://127.0.0.1:" + port + "/login");
        cfg.setUsername("alice");
        cfg.setPassword("secret");

        ScanResult res = engine.scan("http://127.0.0.1:" + port + "/", policy, cfg, ScanObserver.none(), () -> false);
        assertEquals(AuthState.AUTHENTICATED, res.getAuthSummary().getFinalState());
        assertTrue(res.getEndpoints().stream().anyMatch(ep -> "/auth-only/debug".equals(ep.getUri().getPath())
                && ep.getAuthClassification() == EndpointAuthClassification.AUTHENTICATED_ONLY));
        assertTrue(res.getFindings().stream().anyMatch(f -> f.getAccessContext() == AccessContext.AUTHENTICATED
                && "VULNSCOPE-HEADER-001".equals(f.getDefinitionId())),
                "Expected Phase B Security Headers finding on AUTHENTICATED_ONLY route");
        assertTrue(res.getFindings().stream().anyMatch(f -> f.getAccessContext() == AccessContext.AUTHENTICATED
                && "VULNSCOPE-SOURCE-001".equals(f.getDefinitionId())),
                "Expected Phase B Source Comment finding on AUTHENTICATED_ONLY route");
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

    private static String queryValue(String rawQuery, String key) {
        if (rawQuery == null || rawQuery.isBlank()) return "";
        for (String pair : rawQuery.split("&")) {
            int eq = pair.indexOf('=');
            String k = eq >= 0 ? pair.substring(0, eq) : pair;
            if (key.equals(k)) return eq >= 0 ? URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8) : "";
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

    @Test
    void crawlsAndTestsInsideRedirectedAuthenticatedLocationAndAuthenticatedRoot() throws Exception {
        server = startServer(ex -> {
            String path = ex.getRequestURI().getPath();
            String query = ex.getRequestURI().getRawQuery();
            String cookie = ex.getRequestHeaders().getFirst("Cookie");
            boolean authed = cookie != null && cookie.contains("sid=redir-ok");

            if ("/".equals(path)) {
                if (authed) {
                    send(ex, 200, "text/html", """
                            <html><body>
                              <a href="/account/dashboard">Dashboard</a>
                              <a href="/admin/reports?id=1">Reports</a>
                              <a href="/logout">Logout</a>
                            </body></html>""");
                } else {
                    send(ex, 200, "text/html", "<html><body><a href='/login'>Login</a></body></html>");
                }
            } else if ("/login".equals(path) && "GET".equals(ex.getRequestMethod())) {
                send(ex, 200, "text/html",
                        "<form method='POST' action='/login'><input name='user'><input type='password' name='pass'></form>");
            } else if ("/login".equals(path) && "POST".equals(ex.getRequestMethod())) {
                ex.getResponseHeaders().add("Set-Cookie", "sid=redir-ok; Path=/");
                ex.getResponseHeaders().add("Location", "/account/dashboard");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else if ("/account/dashboard".equals(path)) {
                if (!authed) { send(ex, 401, "text/html", "Unauthorized"); return; }
                send(ex, 200, "text/html", """
                        <html><body>Welcome Dashboard Logout
                          <a href="/account/settings?tab=general">Settings</a>
                          <a href="/logout.php">Logout</a>
                        </body></html>""");
            } else if ("/logout.php".equals(path)) {
                // Must NEVER be fetched during authenticated crawl; if hit, it destroys the session
                ex.getResponseHeaders().add("Set-Cookie", "sid=deleted; Max-Age=0; Path=/");
                ex.getResponseHeaders().add("Location", "/login");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            } else if ("/account/settings".equals(path)) {
                if (!authed) { send(ex, 401, "text/html", "Unauthorized"); return; }
                String tab = queryValue(query, "tab");
                send(ex, 200, "text/html", "<html><body>Tab: " + tab + "</body></html>");
            } else if ("/admin/reports".equals(path)) {
                if (!authed) { send(ex, 401, "text/html", "Unauthorized"); return; }
                String id = queryValue(query, "id");
                if (id.contains("'")) {
                    send(ex, 500, "text/html", "SQLite syntax error near '" + id + "'");
                } else {
                    send(ex, 200, "text/html", "<html><body>Report " + id + "</body></html>");
                }
            } else {
                send(ex, 404, "text/html", "Not found");
            }
        });
        int port = server.getAddress().getPort();
        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);
        policy.setMaxRequests(180);

        AuthConfig cfg = new AuthConfig();
        cfg.setEnabled(true);
        cfg.setMethod(AuthMethod.HTML_FORM);
        cfg.setLoginUrl("http://127.0.0.1:" + port + "/login");
        cfg.setUsername("alice");
        cfg.setPassword("secret");

        ScanResult res = engine.scan("http://127.0.0.1:" + port + "/", policy, cfg, ScanObserver.none(), () -> false);
        assertNotNull(res.getAuthSummary());
        assertEquals(AuthState.AUTHENTICATED, res.getAuthSummary().getFinalState());
        assertTrue(res.getEndpoints().stream().anyMatch(ep -> ep.getUri().getPath().equals("/account/settings")
                && ep.getAuthClassification() == EndpointAuthClassification.AUTHENTICATED_ONLY),
                "Redirected landing sub-route /account/settings should be crawled and classified AUTHENTICATED_ONLY");
        assertTrue(res.getEndpoints().stream().anyMatch(ep -> ep.getUri().getPath().equals("/admin/reports")
                && ep.getAuthClassification() == EndpointAuthClassification.AUTHENTICATED_ONLY),
                "Authenticated root link /admin/reports should be crawled and classified AUTHENTICATED_ONLY");
        assertTrue(res.getFindings().stream().anyMatch(f -> f.getAccessContext() == AccessContext.AUTHENTICATED
                && f.getEndpoint() != null && f.getEndpoint().contains("/account/settings")),
                "Reflected XSS inside redirected authenticated route /account/settings should be tested and detected");
        assertTrue(res.getFindings().stream().anyMatch(f -> f.getAccessContext() == AccessContext.AUTHENTICATED
                && f.getEndpoint() != null && f.getEndpoint().contains("/admin/reports")),
                "SQLi inside authenticated root route /admin/reports should be tested and detected");
    }
}
