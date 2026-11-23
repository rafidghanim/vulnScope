package com.vulnscope.service;

import com.vulnscope.model.ScanSettingsState;
import com.vulnscope.repository.FingerprintRepository;
import com.vulnscope.repository.JsonFingerprintRepository;
import com.vulnscope.repository.JsonVulnerabilityRepository;
import com.vulnscope.repository.VulnerabilityRepository;
import com.vulnscope.repository.SecretPatternRepository;
import com.vulnscope.repository.JsonSecretPatternRepository;
import com.vulnscope.scanner.CompositeMatcher;
import com.vulnscope.scanner.CookieAttributeMatcher;
import com.vulnscope.scanner.CookieSecurityScanner;
import com.vulnscope.scanner.CorsSecurityScanner;
import com.vulnscope.scanner.DetectionMatcher;
import com.vulnscope.scanner.DirectoryListingScanner;
import com.vulnscope.scanner.EndpointMatcher;
import com.vulnscope.scanner.ErrorDisclosureScanner;
import com.vulnscope.scanner.HeaderMatcher;
import com.vulnscope.scanner.HtmlPatternMatcher;
import com.vulnscope.scanner.HttpStatusMatcher;
import com.vulnscope.scanner.InformationDisclosureScanner;
import com.vulnscope.scanner.MixedContentScanner;
import com.vulnscope.scanner.OpenRedirectIndicatorScanner;
import com.vulnscope.scanner.ParameterInjectionScanner;
import com.vulnscope.scanner.SafeHttpScanner;
import com.vulnscope.scanner.ScannerModuleRegistry;
import com.vulnscope.scanner.SecurityHeaderScanner;
import com.vulnscope.scanner.SensitiveEndpointScanner;
import com.vulnscope.scanner.SourceCommentScanner;
import com.vulnscope.scanner.TechnologyVersionMatcher;
import com.vulnscope.scanner.TechnologyVulnerabilityScanner;
import com.vulnscope.scanner.TlsConfigurationMatcher;
import com.vulnscope.scanner.TlsScanner;
import com.vulnscope.scanner.SecretExposureScanner;
import com.vulnscope.scanner.RegexSecretPatternMatcher;
import com.vulnscope.util.SecretRedactor;
import com.vulnscope.verification.IdorVerifier;
import com.vulnscope.verification.OpenRedirectVerifier;
import com.vulnscope.verification.PathTraversalVerifier;
import com.vulnscope.verification.ReflectedXssVerifier;
import com.vulnscope.verification.SqlInjectionVerifier;
import com.vulnscope.verification.SsrfVerifier;
import com.vulnscope.verification.SstiVerifier;
import com.vulnscope.verification.VerificationEngine;
import java.util.ArrayList;
import java.util.List;

/**
 * Application composition root for constructor-based dependency injection.
 *
 * <p>It creates the shared repositories, engines, matcher strategies, ordered scanner modules,
 * persistence service, and report service. Controllers receive these ready-to-use collaborators;
 * domain services do not look up global state.</p>
 */
public class ServiceRegistry {
    private final HistoryService historyService;
    private final ReportService reportService;
    private final ScanEngine scanEngine;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final FingerprintRepository fingerprintRepository;
    private final SecretPatternRepository secretPatternRepository;
    private final ThemeService themeService;
    private final ScanSettingsState scanSettingsState = new ScanSettingsState();

    public ServiceRegistry() {
        this.vulnerabilityRepository = new JsonVulnerabilityRepository();
        this.fingerprintRepository = new JsonFingerprintRepository();
        this.secretPatternRepository = new JsonSecretPatternRepository();
        HttpService http = new HttpService();
        HtmlAnalysisService html = new HtmlAnalysisService();
        CrawlerService crawler = new CrawlerService(http, html);
        FingerprintEngine fingerprints = new FingerprintEngine(fingerprintRepository);

        List<DetectionMatcher> basicMatchers = List.of(
                new TechnologyVersionMatcher(), new HeaderMatcher(), new CookieAttributeMatcher(),
                new HtmlPatternMatcher(), new EndpointMatcher(), new HttpStatusMatcher(),
                new TlsConfigurationMatcher());
        List<DetectionMatcher> allMatchers = new ArrayList<>(basicMatchers);
        allMatchers.add(new CompositeMatcher(basicMatchers));
        DetectionEngine detection = new DetectionEngine(allMatchers);
        ScannerModuleRegistry modules = new ScannerModuleRegistry(List.of(
                new SecurityHeaderScanner(detection, vulnerabilityRepository),
                new CorsSecurityScanner(http),
                new CookieSecurityScanner(detection, vulnerabilityRepository),
                new InformationDisclosureScanner(detection, vulnerabilityRepository),
                new DirectoryListingScanner(detection, vulnerabilityRepository),
                new ErrorDisclosureScanner(detection, vulnerabilityRepository),
                new MixedContentScanner(detection, vulnerabilityRepository),
                new SourceCommentScanner(detection, vulnerabilityRepository),
                new SecretExposureScanner(new RegexSecretPatternMatcher(secretPatternRepository), new SecretRedactor(), new SecretConfidenceCalculator()),
                new SafeHttpScanner(detection, vulnerabilityRepository),
                new SensitiveEndpointScanner(http),
                new OpenRedirectIndicatorScanner(http),
                new ParameterInjectionScanner(http),
                new TlsScanner(detection, vulnerabilityRepository),
                new TechnologyVulnerabilityScanner(detection, vulnerabilityRepository)));
        VerificationEngine verifiers = new VerificationEngine(List.of(
                new OpenRedirectVerifier(http),
                new ReflectedXssVerifier(http),
                new SqlInjectionVerifier(http),
                new PathTraversalVerifier(http),
                new SstiVerifier(http),
                new SsrfVerifier(http),
                new IdorVerifier(http)));
        this.scanEngine = new ScanEngine(http, crawler, fingerprints, modules, new FindingEngine(), html, verifiers);
        this.historyService = new HistoryService();
        this.reportService = new ReportService();
        this.themeService = new ThemeService();
    }

    public ScanEngine getScanEngine() { return scanEngine; }
    public HistoryService getHistoryService() { return historyService; }
    public ReportService getReportService() { return reportService; }
    public VulnerabilityRepository getVulnerabilityRepository() { return vulnerabilityRepository; }
    public FingerprintRepository getFingerprintRepository() { return fingerprintRepository; }
    public SecretPatternRepository getSecretPatternRepository() { return secretPatternRepository; }
    public ThemeService getThemeService() { return themeService; }
    public ScanSettingsState getScanSettingsState() { return scanSettingsState; }
}
