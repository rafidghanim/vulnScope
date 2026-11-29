# Major Class Reference

This reference covers architectural classes and omits trivial property accessors. Package JavaDoc provides the layer boundaries.

## Startup and composition

### `Main` (`com.vulnscope`)

Purpose: JavaFX entry point. Creates `ServiceRegistry`, loads the shell, applies CSS, and shows the stage. It must not contain feature logic.

### `ServiceRegistry` (`com.vulnscope.service`)

Purpose: composition root. Constructs shared repositories/services, matcher strategies, ordered modules, and `ScanEngine`. Register new scanner strategies here.

## Scan orchestration and collection

### `ScanEngine` (`com.vulnscope.service`)

Input: target string, `ScanPolicy`, `ScanObserver`, cancellation supplier. Output: `ScanResult`. Coordinates stages only; vulnerability-specific rules belong in modules or datasets.

### `HttpService` (`com.vulnscope.service`)

Owns safe methods, timeouts, redirect processing, body bounds, headers/cookies/body capture, and TLS-session metadata. Called by `ScanEngine` and `CrawlerService`; consumed as `HttpResponseData`.

### `CrawlerService` (`com.vulnscope.service`)

Consumes a `ScanContext`, discovers and fetches bounded in-scope resources, and mutates context responses/endpoints/forms/metadata. Collaborates with `HttpService`, `HtmlAnalysisService`, `EndpointQueryService`, and `UrlNormalizer`.

### `HtmlAnalysisService` (`com.vulnscope.service`)

Parses static HTML with jsoup. Produces `HtmlAnalysisResult` with links/assets/forms/comments; never executes script or submits a form.

### `EndpointQueryService` (`com.vulnscope.service`)

Owns deterministic identity, parameter/observed-URL aggregation, and scan-ID endpoint queries.

## Fingerprinting and definitions

### `FingerprintEngine` (`com.vulnscope.service`)

Evaluates `FingerprintDefinition` rules supplied by `FingerprintRepository` across collected responses. Produces merged `Technology` observations.

### `VulnerabilityRepository` / `JsonVulnerabilityRepository`

Repository contract and classpath/user-directory JSON implementation. The implementation validates, logs/rejects bad entries, supports tag/category/severity/technology queries, imports one user definition, and publishes statistics/manifest.

### `VulnerabilityDefinitionValidator`

Runtime Java validator for required values and detection-specific fields. It does not invoke the JSON Schema document through a schema library.

### `DetectionEngine`

Chooses `DetectionMatcher` by `DetectionType`, evaluates definitions, and maps positive `DetectionResult` objects into scan-owned `Finding` objects.

### `DetectionMatcher` and implementations

Strategy boundary implemented by `TechnologyVersionMatcher`, `HeaderMatcher`, `CookieAttributeMatcher`, `HtmlPatternMatcher`, `EndpointMatcher`, `HttpStatusMatcher`, `TlsConfigurationMatcher`, and `CompositeMatcher`.

## Module and finding system

### `ScannerModuleRegistry`

Stores modules in registration order and executes requested `ModuleCategory` groups. It aggregates candidate findings but does not deduplicate them.

### `DatasetScannerModule`

Abstract base for tag-selected rule modules. Concrete classes configure tag and category; `DetectionEngine` performs evaluation.

### `SecretExposureScanner`

Passive module over already-fetched textual responses. Checks media/size, invokes a content matcher, redacts, fingerprints, locates, scores, groups by fingerprint, sets context candidates, and emits sanitized findings. It never validates credentials or fetches URLs.

### `RegexSecretPatternMatcher`

Runs repository-precompiled patterns with a 100-match cap and cooperative one-second guard per pattern. Returns ephemeral `PatternMatch` values.

### `FindingEngine`

Merges findings by definition/endpoint/parameter, merges unique evidence, adds a five-point independent-evidence bonus, caps confidence, and sorts by local severity-weight × confidence.

## Persistence and reports

### `HistoryService`

Serializes `ScanHistory`/`ScanResult` to JSON, limits records to 200, writes atomically when possible, deletes by ID, and restores ownership fields from older records.

### `ReportService`, `Exportable`, exporters

Dispatches TXT/JSON serialization by extension. Exporters receive completed sanitized results. JavaFX file selection remains in `ScanController`.

## Presentation

### `MainController`

Owns sidebar routes, page-controller construction, FXML replacement, active styling, and shared `ScanSelectionContext`.

### `ScanController`

Runs `ScanEngine` on a background `Task`, binds progress/cancellation, displays results, saves history, and invokes report export. It contains presentation logic only.

### Scoped controllers

`EndpointController`, `TechnologyController`, `ReconController`, and `FindingsController` receive ordered history plus shared selection. Each displays one selected scan; `FindingsController(cveOnly=true)` powers CVE Matches. `DashboardController`, `HistoryController`, and `SettingsController` handle their focused pages.

### `ScanSelectionContext`

Non-static JavaFX-property state for selected scan/origin/endpoint. It holds UI selection state for cross-page observers and does not store domain state.

## Legacy compatibility classes

`TechnologyDetector` and its three subclasses demonstrate inheritance and are orchestrated by `TechnologyDetectionService` tests. `CVERepository`, `CVEMatcherService`, and `Vulnerability` support the original flat CVE model and old exports. New development should use the data-driven current path unless explicitly maintaining compatibility.
