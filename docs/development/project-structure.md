# Project Structure

The following inventory reflects the current repository. Java files are grouped by their actual package to keep the tree readable; no package or source/resource file category is omitted.

```text
.
├── pom.xml
├── README.md
├── docs/
├── src/
│   ├── main/
│   │   ├── java/com/vulnscope/
│   │   │   ├── Main.java
│   │   │   ├── controller/
│   │   │   ├── exception/
│   │   │   ├── model/
│   │   │   ├── repository/
│   │   │   ├── scanner/
│   │   │   ├── service/
│   │   │   └── util/
│   │   └── resources/
│   │       ├── css/application.css
│   │       ├── data/cves.json
│   │       ├── data/fingerprints.json
│   │       ├── data/patterns/secrets.json
│   │       ├── data/vulnerabilities/
│   │       ├── fxml/
│   │       └── schema/vulnerability-schema.json
│   └── test/
│       ├── java/com/vulnscope/
│       └── resources/data/patterns/secrets-invalid.json
```

## Production packages and exact classes

### `controller`

`DashboardController`, `EndpointController`, `FindingsController`, `HistoryController`, `InfoController`, `MainController`, `ReconController`, `ScanController`, `ScanSelectionContext`, `SettingsController`, `TechnologyController`, and `package-info`.

### `exception`

`CVERepositoryException`, `InvalidTargetException`, `ReportExportException`, `ScanException`, and `package-info`.

### `model`

`ContentSource`, `ContentSourceType`, `DatasetManifest`, `DatasetStatistics`, `DetectionResult`, `DetectionRule`, `DetectionType`, `Endpoint`, `EndpointSource`, `Evidence`, `EvidenceType`, `Finding`, `FindingStatus`, `FingerprintDefinition`, `FingerprintRule`, `FingerprintSource`, `FormInfo`, `HtmlAnalysisResult`, `HttpResponseData`, `ModuleCategory`, `PatternMatch`, `ProductDefinition`, `ScanContext`, `ScanHistory`, `ScanPhase`, `ScanPolicy`, `ScanResult`, `ScanStatus`, `ScanTarget`, `SecretCandidate`, `SecretPatternDefinition`, `Severity`, `Technology`, `TechnologyType`, `TlsMetadata`, `VersionRule`, `Vulnerability`, `VulnerabilityCategory`, `VulnerabilityDefinition`, and `package-info`.

### `repository`

`CVERepository`, `DefinitionImportResult`, `DefinitionValidationResult`, `FingerprintRepository`, `JsonFingerprintRepository`, `JsonSecretPatternRepository`, `JsonVulnerabilityRepository`, `SecretPatternRepository`, `VulnerabilityDefinitionValidator`, `VulnerabilityFeed`, `VulnerabilityRepository`, and `package-info`.

### `scanner`

`CompositeMatcher`, `ContentPatternMatcher`, `CookieAttributeMatcher`, `CookieSecurityScanner`, `CookieTechnologyDetector`, `DatasetScannerModule`, `DetectionMatcher`, `DirectoryListingScanner`, `EndpointMatcher`, `ErrorDisclosureScanner`, `HeaderMatcher`, `HeaderTechnologyDetector`, `HtmlPatternMatcher`, `HtmlTechnologyDetector`, `HttpScanData`, `HttpStatusMatcher`, `InformationDisclosureScanner`, `MixedContentScanner`, `RegexSecretPatternMatcher`, `SafeHttpScanner`, `ScannerModule`, `ScannerModuleRegistry`, `SecretExposureScanner`, `SecurityHeaderScanner`, `SourceCommentScanner`, `TechnologyDetector`, `TechnologyVersionMatcher`, `TechnologyVulnerabilityScanner`, `TlsConfigurationMatcher`, `TlsScanner`, and `package-info`.

### `service`

`CVEMatcherService`, `CrawlResult`, `CrawlerService`, `DetectionEngine`, `EndpointQueryService`, `Exportable`, `FindingEngine`, `FindingQueryService`, `FingerprintEngine`, `HistoryService`, `HtmlAnalysisService`, `HttpService`, `JsonReportExporter`, `ReconQueryService`, `ReportService`, `ScanEngine`, `ScanObserver`, `ScanQueryService`, `SecretConfidenceCalculator`, `ServiceRegistry`, `TechnologyDetectionService`, `TextReportExporter`, and `package-info`.

### `util`

`ConfidenceUtil`, `EntropyUtil`, `EvidenceSanitizer`, `LineIndex`, `LocalDateTimeAdapter`, `OriginUtil`, `SecretRedactor`, `TimeUtil`, `UriAdapter`, `UrlNormalizer`, `UrlValidator`, `VersionUtil`, and `package-info`.

## FXML and presentation resources

`dashboard.fxml`, `endpoints.fxml`, `findings.fxml`, `history.fxml`, `info.fxml`, `main.fxml`, `recon.fxml`, `scan.fxml`, `settings.fxml`, and `technology.fxml` share `css/application.css`.

## Vulnerability dataset

- `apache/`: `CVE-2021-41773.json`, `CVE-2021-42013.json`
- `drupal/`: `CVE-2019-6340.json`
- `nginx/`: `CVE-2021-23017.json`
- `php/`: `CVE-2022-31625.json`
- `tomcat/`: `CVE-2020-1938.json`
- `wordpress/`: `CVE-2023-2745.json`
- `generic/`: `aspnet-version-banner.json`, `directory-listing.json`, `missing-csp.json`, `missing-frame-protection.json`, `missing-hsts.json`, `missing-nosniff.json`, `missing-permissions-policy.json`, `missing-referrer-policy.json`, `mixed-content.json`, `powered-by-banner.json`, `robots-paths.json`, `server-banner.json`, `session-cookie-httponly.json`, `session-cookie-samesite.json`, `session-cookie-secure.json`, `source-comment.json`, `tls-expired.json`, `tls-hostname-mismatch.json`, `tls-legacy-protocol.json`, `tls-near-expiry.json`, `unusual-http-methods.json`, `verbose-error.json`, `weak-csp.json`
- root metadata: `manifest.json`

The older flat `data/cves.json` remains for legacy `CVERepository`; current scans use the directory dataset.

## Tests

The 19 current test classes are `SeverityTest`, `SecretPatternRepositoryTest`, `VulnerabilityRepositoryTest`, `NavigationFxmlSmokeTest`, `ResourceIntegrityTest`, `DetectionMatcherTest`, `TechnologyDetectionServiceTest`, `EndpointOwnershipTest`, `FindingEngineTest`, `FingerprintEngineTest`, `HistoryAndReportServiceTest`, `HtmlAnalysisServiceTest`, `ScanEngineDemoTest`, `SecretExposureScannerTest`, `SecretPersistenceIntegrationTest`, `SecretUtilitiesTest`, `UrlNormalizerTest`, `UrlValidatorTest`, and `VersionUtilTest`. The invalid secret fixture is `src/test/resources/data/patterns/secrets-invalid.json`.

## Directory responsibilities

- `controller`: JavaFX adapters and selection state.
- `model`: domain state shared between layers.
- `repository`: dataset loading and validation boundaries.
- `scanner`: polymorphic analysis/matching strategies.
- `service`: application use cases and infrastructure coordination.
- `util`: focused transformations and Gson adapters.
- `resources/fxml` and `css`: presentation structure/theme.
- `resources/data` and `schema`: bundled rule data and documentation schema.
- `test`: unit, resource, persistence, and integration regression tests.
