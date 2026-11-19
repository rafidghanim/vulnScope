package com.vulnscope.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.vulnscope.model.AccessContext;
import com.vulnscope.model.Endpoint;
import com.vulnscope.model.EndpointAuthClassification;
import com.vulnscope.model.Finding;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.ScanResult;
import com.vulnscope.model.ScanTarget;
import com.vulnscope.util.LocalDateTimeAdapter;
import com.vulnscope.util.UriAdapter;
import java.net.URI;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class AuthSessionAndBudgetTest {

    @Test
    void enforcesCookieDomainPathSecureExpiryAndOriginIsolation() {
        Instant now = Instant.parse("2026-11-28T12:00:00Z");
        URI loginUri = URI.create("https://app.example.test/auth/login");
        AuthSession session = new AuthSession(loginUri, "profile-1");
        session.setActive(true);

        session.ingestSetCookies(loginUri, List.of(
                "sid=secret123; Path=/app; HttpOnly; Secure",
                "root=abc; Path=/",
                "expired=old; Max-Age=0; Path=/",
                "foreign=bad; Domain=evil.test; Path=/",
                "sub=xyz; Domain=example.test; Path=/"), now);

        ScanPolicy strictPolicy = ScanPolicy.safeDefaults();
        strictPolicy.setSameOriginOnly(true);
        strictPolicy.setAllowSubdomains(false);

        // Matching HTTPS path under /app gets longest-path-first ordering
        String appCookies = session.cookieHeaderFor(URI.create("https://app.example.test/app/dashboard"), strictPolicy, now).orElseThrow();
        assertEquals("sid=secret123; root=abc; sub=xyz", appCookies);

        // Non-matching path (/public) must not receive /app cookie
        String publicCookies = session.cookieHeaderFor(URI.create("https://app.example.test/public"), strictPolicy, now).orElseThrow();
        assertEquals("root=abc; sub=xyz", publicCookies);

        // Plain HTTP must not receive Secure cookie (and out-of-scope scheme/port is blocked when sameOriginOnly=true)
        assertTrue(session.cookieHeaderFor(URI.create("http://app.example.test/app/dashboard"), strictPolicy, now).isEmpty());

        // Out-of-scope origin must never receive any cookies
        assertTrue(session.cookieHeaderFor(URI.create("https://other.example.test/app"), strictPolicy, now).isEmpty());
        assertTrue(session.cookieHeaderFor(URI.create("https://evil.test/"), strictPolicy, now).isEmpty());

        // Foreign Set-Cookie injection was rejected
        assertFalse(session.activeCookieNames(now).contains("foreign"));
        assertFalse(session.activeCookieNames(now).contains("expired"));

        // Expiration check
        session.ingestSetCookies(loginUri, List.of("short=val; Max-Age=10; Path=/"), now);
        assertTrue(session.activeCookieNames(now).contains("short"));
        assertFalse(session.activeCookieNames(now.plusSeconds(11)).contains("short"));

        // Clear wipes all cookies and deactivates session
        session.clear();
        assertFalse(session.isActive());
        assertTrue(session.isEmpty());
    }

    @Test
    void enforcesHostOnlySubdomainsMaxAgePrecedenceReplacementIpHostsAndInvalidDomains() {
        Instant now = Instant.parse("2026-11-28T12:00:00Z");
        URI base = URI.create("https://app.example.test/login");
        AuthSession session = new AuthSession(base, "p-edge");

        ScanPolicy allowSubs = ScanPolicy.safeDefaults();
        allowSubs.setSameOriginOnly(true);
        allowSubs.setAllowSubdomains(true);

        // Host-only cookie must NOT be sent to subdomains even when allowSubdomains=true
        session.ingestSetCookies(base, List.of("hostonly=1; Path=/"), now);
        assertTrue(session.cookieHeaderFor(URI.create("https://app.example.test/"), allowSubs, now).isPresent());
        assertTrue(session.cookieHeaderFor(URI.create("https://sub.app.example.test/"), allowSubs, now).isEmpty());

        // Max-Age takes precedence over Expires regardless of attribute order
        session.ingestSetCookies(base, List.of(
                "ma1=v1; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/",
                "ma2=v2; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=60; Path=/"), now);
        assertTrue(session.activeCookieNames(now).containsAll(List.of("ma1", "ma2")));

        // Cookie replacement for same (domain, path, name)
        session.ingestSetCookies(base, List.of("hostonly=2; Path=/"), now);
        assertEquals("ma1=v1; ma2=v2; hostonly=2",
                session.cookieHeaderFor(URI.create("https://app.example.test/"), allowSubs, now).orElseThrow());

        // Invalid Domain rejection (single-label TLD, malformed double-dot)
        session.ingestSetCookies(base, List.of(
                "tld=bad; Domain=test; Path=/",
                "malformed=bad; Domain=..example.test; Path=/"), now);
        assertFalse(session.activeCookieNames(now).contains("tld"));
        assertFalse(session.activeCookieNames(now).contains("malformed"));

        // Local development hostname (localhost) exact-host preserved
        URI localHost = URI.create("http://localhost:5000/login");
        AuthSession localSession = new AuthSession(localHost, "p-local");
        localSession.ingestSetCookies(localHost, List.of("dev=1; Path=/"), now);
        assertEquals("dev=1", localSession.cookieHeaderFor(URI.create("http://localhost:5000/app"), ScanPolicy.safeDefaults(), now).orElseThrow());

        // IPv4 & IPv6 exact-host behavior
        URI ipv4 = URI.create("http://127.0.0.1:5000/login");
        AuthSession ipv4Session = new AuthSession(ipv4, "p-v4");
        ipv4Session.ingestSetCookies(ipv4, List.of("v4=ok; Path=/"), now);
        assertEquals("v4=ok", ipv4Session.cookieHeaderFor(URI.create("http://127.0.0.1:5000/home"), ScanPolicy.safeDefaults(), now).orElseThrow());

        URI ipv6 = URI.create("http://[::1]:5000/login");
        AuthSession ipv6Session = new AuthSession(ipv6, "p-v6");
        ipv6Session.ingestSetCookies(ipv6, List.of("v6=ok; Path=/"), now);
        assertEquals("v6=ok", ipv6Session.cookieHeaderFor(URI.create("http://[::1]:5000/home"), ScanPolicy.safeDefaults(), now).orElseThrow());
    }

    @Test
    void enforcesAtomicSharedBudgetAcrossConcurrentRootAndChildContexts() throws Exception {
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setMaxRequests(100);
        ScanContext root = new ScanContext();
        root.setPolicy(policy);
        root.reserveVerificationBudget();
        assertEquals(15, root.getVerificationReserve());

        ScanContext child1 = root.createChildContext(AccessContext.AUTHENTICATED, null);
        ScanContext child2 = root.createChildContext(AccessContext.AUTHENTICATED, null);
        List<ScanContext> contexts = List.of(root, child1, child2);

        ExecutorService pool = Executors.newFixedThreadPool(6);
        try {
            CountDownLatch startDiscovery = new CountDownLatch(1);
            AtomicInteger discoveryGranted = new AtomicInteger();
            for (int t = 0; t < 6; t++) {
                ScanContext targetCtx = contexts.get(t % contexts.size());
                pool.submit(() -> {
                    try { startDiscovery.await(); } catch (InterruptedException ignored) { }
                    while (targetCtx.tryConsumeRequestBudget()) {
                        discoveryGranted.incrementAndGet();
                    }
                });
            }
            startDiscovery.countDown();
            pool.shutdown();
            assertTrue(pool.awaitTermination(5, TimeUnit.SECONDS));
            assertEquals(85, discoveryGranted.get());
            assertEquals(85, root.getOutboundRequestCount());
        } finally {
            pool.shutdownNow();
        }

        root.releaseVerificationBudget();
        ExecutorService verifyPool = Executors.newFixedThreadPool(4);
        try {
            CountDownLatch startVerify = new CountDownLatch(1);
            AtomicInteger verifyGranted = new AtomicInteger();
            for (int t = 0; t < 4; t++) {
                ScanContext targetCtx = contexts.get(t % contexts.size());
                verifyPool.submit(() -> {
                    try { startVerify.await(); } catch (InterruptedException ignored) { }
                    while (targetCtx.tryConsumeRequestBudget()) {
                        verifyGranted.incrementAndGet();
                    }
                });
            }
            startVerify.countDown();
            verifyPool.shutdown();
            assertTrue(verifyPool.awaitTermination(5, TimeUnit.SECONDS));
            assertEquals(15, verifyGranted.get());
            assertEquals(100, root.getOutboundRequestCount());
        } finally {
            verifyPool.shutdownNow();
        }
    }

    @Test
    void wipesAuthConfigSecretsAndRedactsToString() {
        AuthConfig config = new AuthConfig();
        config.setEnabled(true);
        config.setLoginUrl("http://127.0.0.1:5000/login");
        config.setUsername("alice");
        config.setPassword("SuperSecretPass!");

        assertFalse(config.toString().contains("SuperSecretPass!"));
        assertFalse(config.toString().contains("alice"));
        assertEquals("SuperSecretPass!", new String(config.getPassword()));

        config.clearSecrets();
        assertEquals(0, config.getPassword().length);
        assertNull(config.getUsername());
    }

    @Test
    void childContextSharesSingleGlobalBudgetAndPreservesVerificationReserve() {
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setMaxRequests(100);

        ScanContext root = new ScanContext();
        root.setPolicy(policy);
        root.setTarget(new ScanTarget("http://127.0.0.1:5000/"));
        root.reserveVerificationBudget();
        assertEquals(15, root.getVerificationReserve());

        // Consume 50 requests in anonymous phase
        for (int i = 0; i < 50; i++) {
            assertTrue(root.tryConsumeRequestBudget());
        }

        AuthSession session = new AuthSession(URI.create("http://127.0.0.1:5000/"), "p1");
        ScanContext authChild = root.createChildContext(AccessContext.AUTHENTICATED, session);
        assertEquals(AccessContext.AUTHENTICATED, authChild.getAccessContext());
        assertEquals(50, authChild.getOutboundRequestCount());
        assertEquals(35, authChild.getRemainingRequestBudget());

        // Authenticated phase can consume only the remaining 35 discovery requests (85 cap, 15 still reserved)
        int authConsumed = 0;
        while (authChild.tryConsumeRequestBudget()) {
            authConsumed++;
        }
        assertEquals(35, authConsumed);
        assertEquals(85, root.getOutboundRequestCount());
        assertFalse(root.hasRemainingRequestBudget());

        // Release verification reserve for VerificationEngine
        root.releaseVerificationBudget();
        assertEquals(15, root.getRemainingRequestBudget());

        root.clearTransientAuth();
        authChild.clearTransientAuth();
        assertTrue(session.isEmpty());
    }

    @Test
    void maintainsBackwardCompatibilityWithLegacyScanResultJson() {
        String legacyJson = """
                {
                  "id": "legacy-1",
                  "findings": [
                    { "id": "f1", "definitionId": "VULNSCOPE-HEADER-001", "title": "Missing CSP" }
                  ],
                  "endpoints": [
                    { "method": "GET", "statusCode": 200 }
                  ]
                }
                """;
        Gson gson = new GsonBuilder()
                .registerTypeAdapter(LocalDateTime.class, new LocalDateTimeAdapter())
                .registerTypeAdapter(URI.class, new UriAdapter())
                .create();
        ScanResult result = gson.fromJson(legacyJson, ScanResult.class);
        assertNull(result.getAuthSummary());
        Finding f = result.getFindings().getFirst();
        assertEquals(AccessContext.GUEST, f.getAccessContext());
        Endpoint ep = result.getEndpoints().getFirst();
        assertEquals(AccessContext.GUEST, ep.getAccessContext());
        assertEquals(EndpointAuthClassification.UNVERIFIED, ep.getAuthClassification());
    }
}
