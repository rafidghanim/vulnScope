// TODO(rafid): wire auth discovery and verification budget checks
package com.vulnscope.service;

import com.vulnscope.auth.AuthConfig;
import com.vulnscope.auth.AuthDiscoveryService;
import com.vulnscope.auth.AuthSession;
import com.vulnscope.auth.CredentialProvider;
import com.vulnscope.auth.FormAuthenticator;
import com.vulnscope.auth.FormAuthenticator.AuthAttemptResult;
import com.vulnscope.auth.SessionValidator;
import com.vulnscope.exception.InvalidTargetException;
import com.vulnscope.exception.ScanException;
import com.vulnscope.model.AccessContext;
import com.vulnscope.model.AuthMethod;
import com.vulnscope.model.AuthState;
import com.vulnscope.model.AuthSummary;
import com.vulnscope.model.Endpoint;
import com.vulnscope.model.EndpointAuthClassification;
import com.vulnscope.model.EndpointSource;
import com.vulnscope.model.Finding;
import com.vulnscope.model.HtmlAnalysisResult;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ModuleCategory;
import com.vulnscope.model.ModuleExecutionOutcome;
import com.vulnscope.model.ModuleExecutionRecord;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.ScanPhase;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.ScanResult;
import com.vulnscope.model.ScanStatus;
import com.vulnscope.model.ScanTarget;
import com.vulnscope.scanner.ScannerModuleRegistry;
import com.vulnscope.verification.VerificationEngine;
import com.vulnscope.util.UrlValidator;
import com.vulnscope.util.OriginUtil;
import java.net.URI;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import java.util.logging.Logger;

/**
 * Coordinates a complete bounded assessment without depending on JavaFX.
 *
 * <p>The engine validates the target, collects the primary response, delegates crawling and
 * fingerprinting, executes module categories, deduplicates findings, and assembles a
 * {@code ScanResult}. Detection-specific logic belongs in repositories, matchers, or
 * {@code ScannerModule} implementations rather than this orchestration class.</p>
 */
public class ScanEngine {
    private static final Logger LOGGER = Logger.getLogger(ScanEngine.class.getName());
    private final HttpService httpService;
    private final CrawlerService crawlerService;
    private final FingerprintEngine fingerprintEngine;
    private final ScannerModuleRegistry moduleRegistry;
    private final FindingEngine findingEngine;
    private final HtmlAnalysisService htmlAnalysisService;
    private final VerificationEngine verificationEngine;

    public ScanEngine(HttpService httpService, CrawlerService crawlerService, FingerprintEngine fingerprintEngine,
                      ScannerModuleRegistry moduleRegistry, FindingEngine findingEngine,
                      HtmlAnalysisService htmlAnalysisService) {
        this(httpService, crawlerService, fingerprintEngine, moduleRegistry, findingEngine, htmlAnalysisService,
                new VerificationEngine(List.of()));
    }

    public ScanEngine(HttpService httpService, CrawlerService crawlerService, FingerprintEngine fingerprintEngine,
                      ScannerModuleRegistry moduleRegistry, FindingEngine findingEngine,
                      HtmlAnalysisService htmlAnalysisService, VerificationEngine verificationEngine) {
        this.httpService = httpService;
        this.crawlerService = crawlerService;
        this.fingerprintEngine = fingerprintEngine;
        this.moduleRegistry = moduleRegistry;
        this.findingEngine = findingEngine;
        this.htmlAnalysisService = htmlAnalysisService;
        this.verificationEngine = verificationEngine == null ? new VerificationEngine(List.of()) : verificationEngine;
    }

    /** Runs a scan with safe default policy, no progress listener, and no cancellation signal. */
    public ScanResult scan(String target) throws InvalidTargetException, ScanException {
        return scan(target, ScanPolicy.safeDefaults(), ScanObserver.none(), () -> false);
    }

    /**
     * Runs one synchronous service-layer scan. Callers such as {@code ScanController} must invoke
     * this method off the JavaFX Application Thread.
     */
    public ScanResult scan(String target, ScanPolicy policy, ScanObserver observer,
                           BooleanSupplier cancelled) throws InvalidTargetException, ScanException {
        return scan(target, policy, null, observer, cancelled);
    }

    /** Tests HTML form authentication against a target using a bounded ephemeral context. */
    public AuthAttemptResult testAuthentication(String targetUrl, ScanPolicy policy, AuthConfig authConfig)
            throws InvalidTargetException {
        return testAuthentication(targetUrl, policy, authConfig, null);
    }

    /** Tests HTML form authentication with an optional protected-route verification URI. */
    public AuthAttemptResult testAuthentication(String targetUrl, ScanPolicy policy, AuthConfig authConfig,
                                                URI protectedProbeUri) throws InvalidTargetException {
        URI uri = UrlValidator.validate(targetUrl);
        ScanPolicy effectivePolicy = policy == null ? ScanPolicy.safeDefaults() : policy;
        URI effectiveProbe = protectedProbeUri != null
                ? validateProtectedProbeUri(uri, effectivePolicy, protectedProbeUri)
                : resolveAndValidateProtectedProbe(uri, effectivePolicy, authConfig == null ? null : authConfig.getProtectedProbeUrl());
        ScanContext ctx = new ScanContext();
        ctx.setScanId(UUID.randomUUID().toString());
        ctx.setTarget(new ScanTarget(uri.toString()));
        ctx.setPolicy(effectivePolicy);
        FormAuthenticator authenticator = new FormAuthenticator(httpService, htmlAnalysisService);
        return authenticator.authenticate(authConfig, ctx, effectiveProbe);
    }

    /**
     * Runs one synchronous two-phase (anonymous + optional authenticated) assessment.
     */
    public ScanResult scan(String target, ScanPolicy policy, AuthConfig authConfig, ScanObserver observer,
                           BooleanSupplier cancelled) throws InvalidTargetException, ScanException {
        return scan(target, policy, authConfig, null, observer, cancelled);
    }

    /**
     * Runs one synchronous two-phase assessment with optional automatic authentication discovery
     * and non-blocking in-memory credential acquisition.
     */
    public ScanResult scan(String target, ScanPolicy policy, AuthConfig authConfig,
                           CredentialProvider credentialProvider, ScanObserver observer,
                           BooleanSupplier cancelled) throws InvalidTargetException, ScanException {
        try {
            return executeScan(target, policy, authConfig, credentialProvider, observer, cancelled);
        } finally {
            if (authConfig != null) authConfig.clearSecrets();
        }
    }

    private ScanResult executeScan(String target, ScanPolicy policy, AuthConfig authConfig,
                                   CredentialProvider credentialProvider, ScanObserver observer,
                                   BooleanSupplier cancelled) throws InvalidTargetException, ScanException {
        URI uri = UrlValidator.validate(target);
        ScanPolicy effectivePolicy = policy == null ? ScanPolicy.safeDefaults() : policy;
        ScanObserver progress = observer == null ? ScanObserver.none() : observer;
        BooleanSupplier cancellation = cancelled == null ? () -> false : cancelled;
        long started = System.nanoTime();
        LOGGER.info(() -> "Scan started: " + uri.getScheme() + "://" + uri.getAuthority());

        ensureNotCancelled(cancellation);
        progress.onProgress(ScanPhase.CONNECTING, 0.04, 0, 0);
        HttpResponseData primary = httpService.execute(uri, "GET", effectivePolicy);
        ScanContext rootContext = context(uri, effectivePolicy, primary);
        rootContext.recordOutboundRequests(1 + primary.getRedirectChain().size());
        rootContext.reserveVerificationBudget();
        boolean shouldConsiderAuth = authConfig != null && (authConfig.isEnabled() || authConfig.isAutoDiscoveryEnabled());
        if (shouldConsiderAuth) {
            rootContext.reserveAuthBudget();
        }
        progress.onProgress(ScanPhase.FETCHING_TARGET, 0.18, rootContext.getOutboundRequestCount(), 1);

        ScanContext authContext = null;
        AuthSummary authSummary = null;
        AuthAttemptResult authResult = null;
        URI loginUri = authConfig != null && authConfig.getLoginUrl() != null
                ? parseHttpUri(authConfig.getLoginUrl()) : null;
        boolean authSessionExpired = false;
        List<String> untestedAuthRoutes = new ArrayList<>();
        int totalPages = 0;

        try {
            // Phase A — Anonymous
            ensureNotCancelled(cancellation);
            CrawlResult crawl = crawlerService.crawl(rootContext, progress, cancellation);
            totalPages += crawl.pagesCrawled();
            progress.onProgress(ScanPhase.FINGERPRINTING, 0.45, rootContext.getOutboundRequestCount(), totalPages);
            rootContext.setTechnologies(fingerprintEngine.detect(rootContext));

            ensureNotCancelled(cancellation);
            progress.onProgress(ScanPhase.PASSIVE_CHECKS, 0.55, rootContext.getOutboundRequestCount(), totalPages);
            var anonCandidates = new ArrayList<Finding>();
            var moduleRecords = new ArrayList<ModuleExecutionRecord>();
            try {
                runBatch(rootContext, Set.of(ModuleCategory.PASSIVE, ModuleCategory.CONFIGURATION), cancellation, anonCandidates, moduleRecords);
                progress.onProgress(ScanPhase.SAFE_CHECKS, 0.65, rootContext.getOutboundRequestCount(), totalPages);
                runBatch(rootContext, Set.of(ModuleCategory.SAFE_ACTIVE), cancellation, anonCandidates, moduleRecords);
                progress.onProgress(ScanPhase.MATCHING_DEFINITIONS, 0.72, rootContext.getOutboundRequestCount(), totalPages);
                runBatch(rootContext, Set.of(ModuleCategory.TECHNOLOGY), cancellation, anonCandidates, moduleRecords);
            } catch (java.util.concurrent.CancellationException ex) {
                throw new ScanException("The scan was cancelled.", ex);
            }
            anonCandidates.forEach(f -> f.setAccessContext(AccessContext.GUEST));
            int anonRequestsUsed = rootContext.getOutboundRequestCount();

            var allCandidates = new ArrayList<Finding>(anonCandidates);
            var combinedEndpoints = new ArrayList<Endpoint>(rootContext.getEndpoints());
            var combinedForms = new ArrayList<com.vulnscope.model.FormInfo>(rootContext.getForms());

            // Authentication & Phase B — Authenticated (only when enabled or auto-discovered & AUTHENTICATED)
            rootContext.releaseAuthBudget();
            if (shouldConsiderAuth) {
                List<String> discoveryEvidence = List.of();
                AuthDiscoveryService.AuthDiscoveryResult discovery = null;
                if ((loginUri == null || (authConfig.isAutoRegisterEnabled() && !authConfig.hasCredentials()))
                        && authConfig.isAutoDiscoveryEnabled()) {
                    progress.onProgress(ScanPhase.DISCOVERING_AUTH, 0.74, rootContext.getOutboundRequestCount(), totalPages);
                    discovery = new AuthDiscoveryService().discover(
                            rootContext, effectivePolicy, httpService, htmlAnalysisService, cancellation,
                            authConfig.isAutoRegisterEnabled());
                    if (loginUri == null && discovery.bestLoginForm() != null) {
                        URI discoveredUri = discovery.bestLoginForm().pageUrl() != null
                                ? discovery.bestLoginForm().pageUrl()
                                : discovery.bestLoginForm().actionUrl();
                        loginUri = discoveredUri;
                        authConfig.setLoginUrl(discoveredUri.toString());
                        discoveryEvidence = discovery.bestLoginForm().evidenceReasons();
                    }
                }

                boolean hasManualLoginUrl = authConfig.getLoginUrl() != null && !authConfig.getLoginUrl().isBlank();
                boolean hasDiscoveredReg = discovery != null && !discovery.registrationForms().isEmpty();
                if (loginUri == null && !authConfig.isEnabled() && !hasManualLoginUrl && !(authConfig.isAutoRegisterEnabled() && hasDiscoveredReg)) {
                    // Case C — Authentication is not necessary; complete anonymous scan normally.
                    authSummary = null;
                } else {
                    authSummary = new AuthSummary();
                    authSummary.setMethod(authConfig.getMethod());
                    authSummary.setProfileId(authConfig.getProfileId());
                    authSummary.setRoleLabel(authConfig.getRoleLabel());
                    authSummary.setAnonymousRequestsUsed(anonRequestsUsed);
                    authSummary.setAnonymousRouteCount(rootContext.getEndpoints().size());
                    if (loginUri != null && !discoveryEvidence.isEmpty()) {
                        authSummary.setDiscoveredLoginUrl(loginUri.toString());
                    }

                    URI configuredProbe = resolveAndValidateProtectedProbe(uri, effectivePolicy, authConfig.getProtectedProbeUrl());
                    URI protectedProbe = configuredProbe != null
                            ? configuredProbe
                            : findAnonymousProtectedCandidate(rootContext.getEndpoints(), loginUri);
                    FormAuthenticator authenticator = new FormAuthenticator(httpService, htmlAnalysisService);
                    FormAuthenticator.RegistrationResult regResult = null;
                    if (authConfig.isAutoRegisterEnabled() && !authConfig.hasCredentials() && hasDiscoveredReg) {
                        regResult = authenticator.register(discovery.registrationForms().getFirst(), authConfig, rootContext, protectedProbe);
                        authSummary.setAutoRegistrationAttempted(regResult.attempted());
                        authSummary.setAutoRegistrationSucceeded(regResult.succeeded());
                        authSummary.setRegistrationUrl(regResult.registrationUrl());
                        authSummary.setRegisteredUsername(regResult.registeredUsername());
                        authSummary.setRegistrationDetail(regResult.detail());
                        if (regResult.succeeded() && regResult.session() != null && regResult.state() == AuthState.AUTHENTICATED) {
                            authResult = FormAuthenticator.AuthAttemptResult.of(
                                    AuthState.AUTHENTICATED, regResult.session(), regResult.landingUri(), regResult.detail(), null);
                            java.util.Arrays.fill(regResult.registeredPassword(), '\0');
                        } else if (regResult.succeeded() && regResult.registeredUsername() != null) {
                            String loginId = regResult.registeredUsername();
                            if (discovery != null && discovery.bestLoginForm() != null && regResult.registeredEmail() != null) {
                                boolean loginExpectsEmail = discovery.bestLoginForm().form().getInputs().entrySet().stream()
                                        .anyMatch(e -> "email".equalsIgnoreCase(e.getValue())
                                                || (e.getKey() != null && e.getKey().toLowerCase(java.util.Locale.ROOT).contains("email")));
                                if (loginExpectsEmail) {
                                    loginId = regResult.registeredEmail();
                                }
                            }
                            authConfig.setEnabled(true);
                            authConfig.setUsername(loginId);
                            authConfig.setPassword(regResult.registeredPassword());
                            java.util.Arrays.fill(regResult.registeredPassword(), '\0');
                        } else if (regResult.state() == AuthState.MFA_REQUIRED
                                || regResult.state() == AuthState.AUTHENTICATION_INTERVENTION_REQUIRED) {
                            authSummary.setFinalState(regResult.state());
                            authSummary.setMfaDetected(regResult.state() == AuthState.MFA_REQUIRED);
                            authSummary.setMfaReason(regResult.state() == AuthState.MFA_REQUIRED ? regResult.detail() : null);
                            authSummary.setInterventionReason(regResult.state() == AuthState.AUTHENTICATION_INTERVENTION_REQUIRED ? regResult.detail() : null);
                            authSummary.setAuthRequestsUsed(rootContext.getOutboundRequestCount() - anonRequestsUsed);
                        }
                    }

                    boolean stoppedByRegIntervention = regResult != null && (regResult.state() == AuthState.MFA_REQUIRED
                            || regResult.state() == AuthState.AUTHENTICATION_INTERVENTION_REQUIRED);
                    boolean waitForCredentials = false;
                    if (!stoppedByRegIntervention && authResult == null && loginUri != null && !authConfig.hasCredentials()) {
                        if (credentialProvider != null) {
                            progress.onProgress(ScanPhase.CREDENTIALS_REQUIRED, 0.75, rootContext.getOutboundRequestCount(), totalPages);
                            CredentialProvider.CredentialPromptResult prompt = credentialProvider.requestCredentials(
                                    new CredentialProvider.CredentialPromptRequest(uri, loginUri, discoveryEvidence));
                            try {
                                ensureNotCancelled(cancellation);
                                if (prompt != null && prompt.isSupplied()
                                        && prompt.getUsername() != null && !prompt.getUsername().isBlank()) {
                                    authConfig.setEnabled(true);
                                    authConfig.setUsername(prompt.getUsername());
                                    authConfig.setPassword(prompt.getPassword());
                                } else {
                                    waitForCredentials = true;
                                }
                            } finally {
                                if (prompt != null) prompt.clear();
                            }
                        } else if (!authConfig.isEnabled()) {
                            waitForCredentials = true;
                        }
                    }

                    if (!stoppedByRegIntervention && waitForCredentials) {
                        authSummary.setFinalState(AuthState.CREDENTIALS_REQUIRED);
                        authSummary.setAuthRequestsUsed(rootContext.getOutboundRequestCount() - anonRequestsUsed);
                    } else if (!stoppedByRegIntervention) {
                        int afterAuthRequests;
                        if (authResult == null) {
                            if (loginUri != null && authConfig.hasCredentials()) {
                                authConfig.setEnabled(true);
                            }
                            progress.onProgress(ScanPhase.AUTHENTICATING, 0.75, rootContext.getOutboundRequestCount(), totalPages);
                            try {
                                authResult = authenticator.authenticate(authConfig, rootContext, protectedProbe);
                            } catch (java.util.concurrent.CancellationException ex) {
                                throw new ScanException("The scan was cancelled.", ex);
                            }
                            afterAuthRequests = rootContext.getOutboundRequestCount();
                            authSummary.setAuthRequestsUsed(afterAuthRequests - anonRequestsUsed);
                            authSummary.setFinalState(authResult.state());
                            if (authResult.state() == AuthState.MFA_REQUIRED) {
                                authSummary.setMfaDetected(true);
                                authSummary.setMfaReason(authResult.mfaReason());
                            } else if (authResult.state() == AuthState.AUTHENTICATION_INTERVENTION_REQUIRED) {
                                authSummary.setInterventionReason(authResult.mfaReason());
                            }
                        } else {
                            afterAuthRequests = rootContext.getOutboundRequestCount();
                            authSummary.setAuthRequestsUsed(afterAuthRequests - anonRequestsUsed);
                            authSummary.setFinalState(authResult.state());
                        }

                        if (authResult.state() == AuthState.AUTHENTICATED && authResult.session() != null) {
                            AuthSession session = authResult.session();
                            authContext = rootContext.createChildContext(AccessContext.AUTHENTICATED, session);
                            URI seedUri = authResult.landingUri() != null ? authResult.landingUri() : uri;
                            SessionValidator validator = new SessionValidator();
                            HttpResponseData authLanding = null;
                            if (authContext.hasRemainingRequestBudget()) {
                                try {
                                    authLanding = httpService.execute(seedUri, "GET", authContext, Map.of());
                                } catch (ScanException ex) {
                                    ensureNotCancelled(cancellation);
                                }
                            }
                            if (authLanding != null) {
                                SessionValidator.ValidationOutcome landingCheck = validator.check(authLanding, session, loginUri);
                                if (landingCheck.expired()) {
                                    authSessionExpired = true;
                                    authSummary.setFinalState(AuthState.SESSION_EXPIRED);
                                    authSummary.setSessionExpirationEvents(1);
                                } else {
                                    authContext.setResponses(List.of(authLanding));
                                    progress.onProgress(ScanPhase.AUTHENTICATED_CRAWLING, 0.80, rootContext.getOutboundRequestCount(), totalPages);
                                    URI checkUri = protectedProbe != null ? protectedProbe : authLanding.getUrl();
                                    List<URI> extraSeeds = new ArrayList<>();
                                    extraSeeds.add(uri);
                                    if (protectedProbe != null) extraSeeds.add(protectedProbe);
                                    for (Endpoint anonEp : rootContext.getEndpoints()) {
                                        if (anonEp.getUri() != null
                                                && "GET".equalsIgnoreCase(anonEp.getMethod())
                                                && anonEp.getAuthClassification() != EndpointAuthClassification.PUBLIC) {
                                            extraSeeds.add(anonEp.getUri());
                                        }
                                    }
                                    CrawlerService.AuthenticatedCrawlOutcome authCrawl = crawlerService.crawlAuthenticated(
                                            authContext, progress, cancellation, loginUri, validator, checkUri, extraSeeds);
                                    totalPages += authCrawl.pagesCrawled();
                                    untestedAuthRoutes.addAll(authCrawl.untestedRoutes());
                                    if (authCrawl.sessionExpired()) {
                                        authSessionExpired = true;
                                        authSummary.setFinalState(AuthState.SESSION_EXPIRED);
                                        authSummary.setSessionExpirationEvents(authSummary.getSessionExpirationEvents() + 1);
                                    }

                                    classifyAuthenticatedEndpoints(rootContext, authContext, loginUri, untestedAuthRoutes);
                                    prioritizeAuthenticatedSurface(authContext);
                                    combinedEndpoints.addAll(authContext.getEndpoints());
                                    combinedForms.addAll(authContext.getForms());

                                    if (!authSessionExpired && authContext.hasRemainingRequestBudget()) {
                                        progress.onProgress(ScanPhase.AUTHENTICATED_CHECKS, 0.86, rootContext.getOutboundRequestCount(), totalPages);
                                        Set<String> authModules = Set.of(
                                                "Security Headers", "Cookie Security", "CORS Configuration",
                                                "Information Disclosure", "Directory Listing", "Error Disclosure",
                                                "Source Comment Analysis", "Secret Exposure Scanner",
                                                "Open Redirect Indicator", "Parameter Injection Detector");
                                        var authCandidates = new ArrayList<Finding>();
                                        try {
                                            ScannerModuleRegistry.ExecutionBatch authBatch = moduleRegistry.executeSelected(
                                                    authContext, authModules, cancellation);
                                            authCandidates.addAll(authBatch.findings());
                                            moduleRecords.addAll(authBatch.records());
                                        } catch (java.util.concurrent.CancellationException ex) {
                                            throw new ScanException("The scan was cancelled.", ex);
                                        }
                                        authCandidates.forEach(f -> {
                                            f.setAccessContext(AccessContext.AUTHENTICATED);
                                            f.setAuthProfileId(authConfig.getProfileId());
                                            f.setRoleLabel(authConfig.getRoleLabel());
                                        });
                                        allCandidates.addAll(authCandidates);

                                        if (!verifyPostModuleSessionHealth(authContext, session, validator, loginUri, checkUri)) {
                                            authSessionExpired = true;
                                            authSummary.setFinalState(AuthState.SESSION_EXPIRED);
                                            authSummary.setSessionExpirationEvents(authSummary.getSessionExpirationEvents() + 1);
                                        }
                                    }
                                }
                            }
                            authSummary.setAuthenticatedScanRequestsUsed(rootContext.getOutboundRequestCount() - afterAuthRequests);
                            authSummary.setAuthenticatedRouteCount(authContext.getEndpoints().size());
                            authSummary.setAuthenticatedOnlyRouteCount((int) authContext.getEndpoints().stream()
                                    .filter(ep -> ep.getAuthClassification() == EndpointAuthClassification.AUTHENTICATED_ONLY)
                                    .count());
                        }
                    }
                }
            }

            var findings = findingEngine.deduplicateAndPrioritize(allCandidates);
            int preVerifyRequests = rootContext.getOutboundRequestCount();
            rootContext.releaseVerificationBudget();
            try {
                List<Finding> anonFindings = findings.stream()
                        .filter(f -> f.getAccessContext() == AccessContext.GUEST).toList();
                verificationEngine.verify(anonFindings, rootContext, cancellation);

                List<Finding> authFindings = findings.stream()
                        .filter(f -> f.getAccessContext() == AccessContext.AUTHENTICATED).toList();
                if (!authFindings.isEmpty()) {
                    if (authContext != null && !authSessionExpired && authContext.getAuthSession() != null
                            && authContext.getAuthSession().isActive()) {
                        verificationEngine.verify(authFindings, authContext, cancellation);
                    } else {
                        for (Finding f : authFindings) {
                            if (f.getEndpoint() != null) untestedAuthRoutes.add(f.getEndpoint());
                        }
                    }
                }
            } catch (java.util.concurrent.CancellationException ex) {
                throw new ScanException("The scan was cancelled.", ex);
            }

            if (authSummary != null) {
                authSummary.setVerificationRequestsUsed(rootContext.getOutboundRequestCount() - preVerifyRequests);
                authSummary.setAnonymousFindingCount((int) findings.stream()
                        .filter(f -> f.getAccessContext() == AccessContext.GUEST).count());
                authSummary.setAuthenticatedFindingCount((int) findings.stream()
                        .filter(f -> f.getAccessContext() == AccessContext.AUTHENTICATED).count());
                authSummary.setUntestedRoutes(untestedAuthRoutes.stream().distinct().toList());
            }

            progress.onProgress(ScanPhase.GENERATING_FINDINGS, 0.94, rootContext.getOutboundRequestCount(), totalPages);
            rootContext.setEndpoints(combinedEndpoints);
            rootContext.setForms(combinedForms);
            ScanResult result = resultFrom(rootContext, findings, moduleRecords,
                    rootContext.getOutboundRequestCount(), totalPages, started);
            result.setAuthSummary(authSummary);
            progress.onProgress(ScanPhase.COMPLETE, 1.0, rootContext.getOutboundRequestCount(), totalPages);
            LOGGER.info(() -> "Scan completed with " + findings.size() + " potential findings");
            return result;
        } finally {
            rootContext.releaseAuthBudget();
            rootContext.releaseVerificationBudget();
            rootContext.clearTransientAuth();
            if (authContext != null) authContext.clearTransientAuth();
            if (authConfig != null) authConfig.clearSecrets();
        }
    }

    private boolean verifyPostModuleSessionHealth(ScanContext authContext, AuthSession session,
                                                  SessionValidator validator, URI loginUri, URI checkUri) {
        if (session == null || !session.isActive() || session.isEmpty()) {
            return false;
        }
        if (checkUri == null || !authContext.hasRemainingRequestBudget()) {
            return !validator.check(null, session, loginUri).expired();
        }
        try {
            HttpResponseData checkResp = httpService.execute(checkUri, "GET", authContext, Map.of());
            if (checkResp.getStatusCode() == 401) {
                session.setActive(false);
                return false;
            }
            return !validator.check(checkResp, session, loginUri).expired();
        } catch (ScanException ex) {
            // Conservative on transient probe failure/budget exhaustion: rely on existing session state
            return !validator.check(null, session, loginUri).expired();
        }
    }

    private URI findAnonymousProtectedCandidate(List<Endpoint> anonEndpoints, URI loginUri) {
        if (anonEndpoints == null) return null;
        String loginPath = loginUri == null ? null : OriginUtil.normalizedPath(loginUri);
        for (Endpoint ep : anonEndpoints) {
            if (ep == null || ep.getUri() == null || !"GET".equalsIgnoreCase(ep.getMethod())) continue;
            if (ep.getStatusCode() == 401 || ep.getStatusCode() == 403) return ep.getUri();
            if (loginPath != null && ep.getStatusCode() >= 300 && ep.getStatusCode() < 400
                    && !loginPath.equals(OriginUtil.normalizedPath(ep.getUri()))) {
                return ep.getUri();
            }
        }
        return null;
    }

    private void prioritizeAuthenticatedSurface(ScanContext authContext) {
        if (authContext == null) return;
        Map<String, Integer> priorityByPath = new LinkedHashMap<>();
        List<Endpoint> sortedEndpoints = new ArrayList<>(authContext.getEndpoints());
        sortedEndpoints.sort((a, b) -> Integer.compare(classificationRank(a), classificationRank(b)));
        authContext.setEndpoints(sortedEndpoints);
        for (Endpoint ep : sortedEndpoints) {
            if (ep.getUri() != null) {
                priorityByPath.putIfAbsent(OriginUtil.normalizedPath(ep.getUri()), classificationRank(ep));
            }
        }
        List<HttpResponseData> sortedResponses = new ArrayList<>(authContext.getResponses());
        sortedResponses.sort((a, b) -> {
            int ra = a != null && a.getUrl() != null ? priorityByPath.getOrDefault(OriginUtil.normalizedPath(a.getUrl()), 3) : 3;
            int rb = b != null && b.getUrl() != null ? priorityByPath.getOrDefault(OriginUtil.normalizedPath(b.getUrl()), 3) : 3;
            return Integer.compare(ra, rb);
        });
        authContext.setResponses(sortedResponses);
    }

    private static int classificationRank(Endpoint ep) {
        if (ep == null || ep.getAuthClassification() == null) return 3;
        return switch (ep.getAuthClassification()) {
            case AUTHENTICATED_ONLY -> 0;
            case AUTHENTICATED_DISCOVERED -> 1;
            case UNVERIFIED -> 2;
            case PUBLIC -> 3;
        };
    }

    private void classifyAuthenticatedEndpoints(ScanContext rootContext, ScanContext authContext,
                                                  URI loginUri, List<String> untestedRoutes) {
        Map<String, Endpoint> anonByIdentity = new LinkedHashMap<>();
        for (Endpoint ep : rootContext.getEndpoints()) {
            if (ep.getUri() != null) {
                anonByIdentity.put(OriginUtil.endpointIdentity(ep.getUri(), ep.getMethod()), ep);
            }
        }
        String loginPath = loginUri == null ? null : OriginUtil.normalizedPath(loginUri);
        for (Endpoint authEp : authContext.getEndpoints()) {
            if (authEp.getUri() == null || authEp.getStatusCode() < 200 || authEp.getStatusCode() >= 300) continue;
            String id = OriginUtil.endpointIdentity(authEp.getUri(), authEp.getMethod());
            Endpoint anonEp = anonByIdentity.get(id);
            if (anonEp != null) {
                if (anonEp.getAuthClassification() == EndpointAuthClassification.PUBLIC) {
                    authEp.setAuthClassification(EndpointAuthClassification.PUBLIC);
                    continue;
                }
                if (anonEp.getStatusCode() == 401 || anonEp.getStatusCode() == 403) {
                    authEp.setAuthClassification(EndpointAuthClassification.AUTHENTICATED_ONLY);
                    continue;
                }
            }
            if (!"GET".equalsIgnoreCase(authEp.getMethod()) || !rootContext.hasRemainingRequestBudget()) {
                authEp.setAuthClassification(EndpointAuthClassification.AUTHENTICATED_DISCOVERED);
                continue;
            }
            try {
                // Separate unauthenticated probe using rootContext (no AuthSession cookie) within global budget
                HttpResponseData anonProbe = httpService.execute(authEp.getUri(), "GET", rootContext, Map.of());
                int st = anonProbe.getStatusCode();
                boolean redirectedToLogin = loginPath != null && anonProbe.getUrl() != null
                        && loginPath.equals(OriginUtil.normalizedPath(anonProbe.getUrl()))
                        && !loginPath.equals(OriginUtil.normalizedPath(authEp.getUri()));
                if (st == 401 || st == 403 || redirectedToLogin) {
                    authEp.setAuthClassification(EndpointAuthClassification.AUTHENTICATED_ONLY);
                } else if (st >= 200 && st < 300) {
                    authEp.setAuthClassification(EndpointAuthClassification.PUBLIC);
                } else {
                    authEp.setAuthClassification(EndpointAuthClassification.AUTHENTICATED_DISCOVERED);
                }
            } catch (ScanException ex) {
                authEp.setAuthClassification(EndpointAuthClassification.AUTHENTICATED_DISCOVERED);
            }
        }
    }

    private static URI resolveAndValidateProtectedProbe(URI targetUri, ScanPolicy policy, String rawProbeUrl)
            throws InvalidTargetException {
        if (rawProbeUrl == null || rawProbeUrl.isBlank()) return null;
        String trimmed = rawProbeUrl.trim();
        URI candidate;
        try {
            candidate = trimmed.startsWith("/") ? targetUri.resolve(trimmed) : URI.create(trimmed);
        } catch (IllegalArgumentException ex) {
            throw new InvalidTargetException("Protected probe URL is invalid.");
        }
        return validateProtectedProbeUri(targetUri, policy, candidate);
    }

    private static URI validateProtectedProbeUri(URI targetUri, ScanPolicy policy, URI candidate)
            throws InvalidTargetException {
        if (candidate == null) return null;
        URI normalizedCandidate = OriginUtil.normalizeOrigin(candidate);
        if (normalizedCandidate == null) {
            throw new InvalidTargetException("Protected probe URL must use http or https with a valid host.");
        }
        UrlValidator.validate(candidate.toString());
        if (policy == null || policy.isSameOriginOnly()) {
            URI targetOrigin = OriginUtil.normalizeOrigin(targetUri);
            if (!normalizedCandidate.equals(targetOrigin)) {
                throw new InvalidTargetException("Protected probe URL must stay within the target origin.");
            }
        }
        return candidate;
    }

    private static URI parseHttpUri(String raw) {
        if (raw == null || raw.isBlank()) return null;
        try {
            URI u = URI.create(raw.trim());
            return ("http".equalsIgnoreCase(u.getScheme()) || "https".equalsIgnoreCase(u.getScheme())) && u.getHost() != null ? u : null;
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    /** Returns the primary fully offline response set used for reliable classroom demonstrations. */
    public ScanResult demoScan() { return demoScan(ScanObserver.none(), () -> false); }

    /** Creates the two independent offline demo scan instances used by site-scoping views. */
    public List<ScanResult> demoScans(ScanObserver observer, BooleanSupplier cancelled) {
        ScanResult primary = demoScan(observer, cancelled);
        if (cancelled != null && cancelled.getAsBoolean()) return List.of(primary);
        ScanResult secondary = secondaryDemoScan();
        // The secondary site is an older independent scan instance, keeping test.local as the demo workspace default.
        secondary.setTimestamp(primary.getTimestamp().minusMinutes(1));
        return List.of(primary, secondary);
    }

    public ScanResult demoScan(ScanObserver observer, BooleanSupplier cancelled) {
        ScanObserver progress = observer == null ? ScanObserver.none() : observer;
        long started = System.nanoTime();
        URI uri = URI.create("https://test.local/");
        progress.onProgress(ScanPhase.CONNECTING, 0.06, 0, 0);
        HttpResponseData primary = demoPrimary(uri);
        ScanContext context = context(uri, ScanPolicy.safeDefaults(), primary);
        context.getMetadata().put("offlineDemo", "true");
        progress.onProgress(ScanPhase.FETCHING_TARGET, 0.20, 1, 1);

        HtmlAnalysisResult analysis = htmlAnalysisService.analyze(primary, 1);
        HttpResponseData javascript = response(URI.create("https://test.local/assets/app.js"), "application/javascript", """
                window.config = {
                    api_key: "VULNSCOPEDEMO1234567890",
                    client_secret: "DEMOSECRET123456789ABCDE"
                };
                //# sourceMappingURL=app.js.map
                """);
        HttpResponseData api = response(URI.create("https://test.local/api/users"), "application/json", "{\"users\":[],\"environment\":\"demo\"}");
        context.getResponses().addAll(List.of(javascript, api));
        List<Endpoint> demoEndpoints = new ArrayList<>(analysis.getEndpoints());
        demoEndpoints.add(endpoint(uri, "GET", 200, "text/html", 0, EndpointSource.TARGET, null));
        demoEndpoints.add(endpoint(URI.create("https://test.local/leet"), "GET", 200, "text/html", 1, EndpointSource.LINK, uri));
        demoEndpoints.add(endpoint(javascript.getUrl(), "GET", 200, javascript.getContentType(), 1, EndpointSource.SCRIPT, uri));
        demoEndpoints.add(endpoint(api.getUrl(), "GET", 200, api.getContentType(), 1, EndpointSource.LINK, uri));
        context.setEndpoints(new EndpointQueryService().aggregate(demoEndpoints));
        context.setForms(analysis.getForms());
        context.getMetadata().put("pageTitle", analysis.getTitle());
        context.getMetadata().put("htmlComments", String.join("\n", analysis.getComments()));
        HttpResponseData options = new HttpResponseData();
        options.setUrl(uri); options.setMethod("OPTIONS"); options.setStatusCode(204);
        options.setHeaders(Map.of("Allow", List.of("GET, POST, HEAD, OPTIONS, TRACE")));
        context.getResponses().add(options);
        progress.onProgress(ScanPhase.DISCOVERING_ENDPOINTS, 0.46, 4, 3);

        context.setTechnologies(fingerprintEngine.detect(context));
        progress.onProgress(ScanPhase.FINGERPRINTING, 0.60, 4, 3);
        if (cancelled != null && cancelled.getAsBoolean()) throw new IllegalStateException("The demo scan was cancelled.");
        progress.onProgress(ScanPhase.PASSIVE_CHECKS, 0.72, 4, 3);
        var candidates = new ArrayList<com.vulnscope.model.Finding>();
        var moduleRecords = new ArrayList<ModuleExecutionRecord>();
        BooleanSupplier cancelCheck = cancelled == null ? () -> false : cancelled;
        runBatch(context, Set.of(ModuleCategory.PASSIVE, ModuleCategory.CONFIGURATION), cancelCheck, candidates, moduleRecords);
        progress.onProgress(ScanPhase.SAFE_CHECKS, 0.82, 4, 3);
        runBatch(context, Set.of(ModuleCategory.SAFE_ACTIVE), cancelCheck, candidates, moduleRecords);
        progress.onProgress(ScanPhase.MATCHING_DEFINITIONS, 0.90, 4, 3);
        runBatch(context, Set.of(ModuleCategory.TECHNOLOGY), cancelCheck, candidates, moduleRecords);
        var findings = findingEngine.deduplicateAndPrioritize(candidates);
        ScanResult result = resultFrom(context, findings, moduleRecords, 4, 3, started);
        progress.onProgress(ScanPhase.COMPLETE, 1.0, 4, 3);
        return result;
    }

    private ScanResult secondaryDemoScan() {
        long started = System.nanoTime();
        URI uri = URI.create("https://demo.local/");
        HttpResponseData primary = response(uri, "text/html", "<html><head><title>Secondary Demo</title></head><body><a href='/admin'>Admin</a></body></html>");
        primary.setHeaders(Map.of("Server", List.of("nginx"), "Content-Type", List.of("text/html")));
        HttpResponseData robots = response(URI.create("https://demo.local/robots.txt"), "text/plain", "User-agent: *\nDisallow: /admin\n");
        ScanContext context = context(uri, ScanPolicy.safeDefaults(), primary);
        context.getMetadata().put("offlineDemo", "true");
        context.getResponses().add(robots);
        HtmlAnalysisResult analysis = htmlAnalysisService.analyze(primary, 1);
        List<Endpoint> endpoints = new ArrayList<>(analysis.getEndpoints());
        endpoints.add(endpoint(uri, "GET", 200, "text/html", 0, EndpointSource.TARGET, null));
        endpoints.add(endpoint(URI.create("https://demo.local/admin"), "GET", 200, "text/html", 1, EndpointSource.LINK, uri));
        endpoints.add(endpoint(robots.getUrl(), "GET", 200, "text/plain", 1, EndpointSource.ROBOTS, uri));
        context.setEndpoints(new EndpointQueryService().aggregate(endpoints));
        context.setTechnologies(fingerprintEngine.detect(context));
        var candidates = new ArrayList<com.vulnscope.model.Finding>();
        var moduleRecords = new ArrayList<ModuleExecutionRecord>();
        runBatch(context, Set.of(ModuleCategory.PASSIVE, ModuleCategory.CONFIGURATION), () -> false, candidates, moduleRecords);
        runBatch(context, Set.of(ModuleCategory.SAFE_ACTIVE, ModuleCategory.TECHNOLOGY), () -> false, candidates, moduleRecords);
        return resultFrom(context, findingEngine.deduplicateAndPrioritize(candidates), moduleRecords, 2, 2, started);
    }

    private void runBatch(ScanContext context, Set<ModuleCategory> categories, BooleanSupplier cancelled,
                          List<com.vulnscope.model.Finding> candidates, List<ModuleExecutionRecord> records) {
        ScannerModuleRegistry.ExecutionBatch batch = moduleRegistry.executeCategories(context, categories, cancelled);
        candidates.addAll(batch.findings());
        records.addAll(batch.records());
    }

    private ScanContext context(URI uri, ScanPolicy policy, HttpResponseData primary) {
        ScanContext context = new ScanContext();
        context.setScanId(UUID.randomUUID().toString());
        context.setTarget(new ScanTarget(uri.toString()));
        context.setPolicy(policy);
        context.getVerificationConfig().setSafePostVerificationEnabled(policy != null && policy.isSafePostVerification());
        context.setResponses(List.of(primary));
        return context;
    }

    private ScanResult resultFrom(ScanContext context, List<com.vulnscope.model.Finding> findings,
                                  List<ModuleExecutionRecord> moduleRecords, int requests, int pages, long started) {
        HttpResponseData primary = context.primaryResponse();
        ScanResult result = new ScanResult();
        result.setId(context.getScanId());
        result.setTarget(context.getTarget());
        result.setTimestamp(LocalDateTime.now());
        result.setHttpStatus(primary == null ? 0 : primary.getStatusCode());
        result.setScanDurationMillis((System.nanoTime() - started) / 1_000_000);
        result.setTechnologies(context.getTechnologies());
        result.setFindings(findings);
        result.setEndpoints(context.getEndpoints());
        result.setForms(context.getForms());
        result.setTlsMetadata(primary == null ? null : primary.getTlsMetadata());
        result.setPolicy(context.getPolicy());
        result.setRequestCount(Math.max(requests, context.getOutboundRequestCount()));
        result.setPagesCrawled(pages);
        result.setModuleResults(moduleRecords);
        boolean hasFailures = moduleRecords.stream().anyMatch(r -> r.getOutcome() == ModuleExecutionOutcome.FAILED);
        result.setStatus(hasFailures ? ScanStatus.COMPLETE_WITH_WARNINGS : ScanStatus.COMPLETE);
        result.setOrigin(OriginUtil.normalizeOrigin(URI.create(context.getTarget().getUrl())));
        result.setSecretCandidates(context.getSecretCandidates());
        return result;
    }

    private HttpResponseData demoPrimary(URI uri) {
        String html = """
                <!doctype html><html><head><title>VulnScope Demo</title>
                <meta name="generator" content="WordPress 6.2">
                <link rel="stylesheet" href="/wp-content/themes/example/style.css">
                <script src="/assets/app.js"></script><img src="http://cdn.test.local/logo.png"></head>
                <body><a href="/leet">Leet</a><a href="/search?q=test">Search</a><a href="/api/users?page=1">API</a>
                <form action="/login" method="post"><input name="username"><input type="password" name="password"><input type="hidden" name="csrf_token"></form>
                <!-- debug endpoint should be reviewed before production -->
                <h1>Educational Demo</h1></body></html>
                """;
        Map<String, List<String>> headers = new LinkedHashMap<>();
        headers.put("Server", List.of("Apache/2.4.49"));
        headers.put("X-Powered-By", List.of("PHP/8.1.2"));
        headers.put("Set-Cookie", List.of("PHPSESSID=abcdef123456; Path=/; Secure"));
        headers.put("Content-Type", List.of("text/html; charset=UTF-8"));
        HttpResponseData response = new HttpResponseData();
        response.setUrl(uri); response.setMethod("GET"); response.setStatusCode(200);
        response.setHeaders(headers); response.setCookies(headers.get("Set-Cookie"));
        response.setBody(html); response.setContentType("text/html; charset=UTF-8");
        response.setContentLength(html.length());
        return response;
    }

    private HttpResponseData response(URI uri, String contentType, String body) {
        HttpResponseData response = new HttpResponseData(); response.setUrl(uri); response.setMethod("GET"); response.setStatusCode(200);
        response.setHeaders(Map.of("Content-Type", List.of(contentType))); response.setContentType(contentType);
        response.setBody(body); response.setContentLength(body.getBytes(java.nio.charset.StandardCharsets.UTF_8).length); return response;
    }

    private Endpoint endpoint(URI uri, String method, int status, String contentType, int depth, EndpointSource source, URI from) {
        Endpoint endpoint = new Endpoint(uri, method, depth, source, from); endpoint.setStatusCode(status); endpoint.setContentType(contentType); return endpoint;
    }

    private void ensureNotCancelled(BooleanSupplier cancelled) throws ScanException {
        if (cancelled.getAsBoolean() || Thread.currentThread().isInterrupted()) throw new ScanException("The scan was cancelled.");
    }
}
