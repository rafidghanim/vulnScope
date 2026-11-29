# Architecture Overview

VulnScope is a Java 21 desktop application. JavaFX controllers are presentation adapters; scanning is a synchronous, JavaFX-independent service operation executed by `ScanController` inside a background `Task`. The shared `ServiceRegistry` is the composition root.

```mermaid
flowchart TD
    Main[Main / main.fxml] --> MC[MainController]
    MC --> Pages[Page controllers + FXML]
    MC --> SR[ServiceRegistry]
    Pages --> SE[ScanEngine]
    SE --> HTTP[HttpService]
    SE --> Crawl[CrawlerService]
    Crawl --> HTML[HtmlAnalysisService]
    Crawl --> EQ[EndpointQueryService]
    SE --> FP[FingerprintEngine]
    FP --> FPR[JsonFingerprintRepository]
    SE --> Registry[ScannerModuleRegistry]
    Registry --> Dataset[DatasetScannerModule subclasses]
    Registry --> Secret[SecretExposureScanner]
    Dataset --> Detect[DetectionEngine]
    Detect --> Matchers[DetectionMatcher strategies]
    Dataset --> VR[JsonVulnerabilityRepository]
    Secret --> CPM[RegexSecretPatternMatcher]
    CPM --> SPR[JsonSecretPatternRepository]
    SE --> FE[FindingEngine]
    SE --> Result[ScanResult]
    Pages --> History[HistoryService]
    Pages --> Reports[ReportService]
    History --> Result
    Reports --> Result
```

## Dependency direction

The intended direction is:

```text
JavaFX/FXML → controller → service → scanner/model/repository/util
```

Models and scanners have no JavaFX dependency. Repositories do not call controllers. `ScanObserver` lets the service publish progress without importing JavaFX; `ScanController` adapts it to `Task.updateProgress` and `Task.updateMessage`.

## Composition root

`Main.start` creates one `ServiceRegistry`. The registry constructs and shares:

- `JsonVulnerabilityRepository`, `JsonFingerprintRepository`, and `JsonSecretPatternRepository`;
- `HttpService`, `CrawlerService`, `HtmlAnalysisService`, and `FingerprintEngine`;
- all `DetectionMatcher` strategies and `DetectionEngine`;
- the ordered `ScannerModuleRegistry`;
- `ScanEngine`, `HistoryService`, and `ReportService`.

The registry is deliberately the only place with the full dependency graph. Add strategy registrations there; do not make services locate dependencies statically.

## Current and retained paths

The active scan path uses `FingerprintEngine`, `VulnerabilityDefinition`, `DetectionEngine`, and `Finding`. `TechnologyDetector`, its three subclasses, `TechnologyDetectionService`, `CVERepository`, `CVEMatcherService`, and legacy `Vulnerability` remain in the codebase for compatibility, tests, and OOP demonstration. They are not invoked by `ScanEngine`.

## Responsibility boundaries

| Layer | Owns | Must not own |
|---|---|---|
| Controller | UI state, bindings, dialogs, navigation | HTTP, crawling, matching, serialization algorithms |
| Service | use-case orchestration and infrastructure operations | JavaFX controls |
| Scanner | one analysis/matching strategy | navigation or unrestricted network access |
| Repository | resource loading, validation, lookup, reload | scan orchestration |
| Model | scan data and ownership | view behavior or service lookup |
| Utility | focused stateless transformations | workflow coordination |

## Error boundaries

HTTP problems become `ScanException` messages. Invalid input becomes `InvalidTargetException`. Report failures become `ReportExportException`. Controllers show readable alerts and log technical exceptions. Dataset repositories reject bad entries and keep valid snapshots available. The current module registry does not isolate arbitrary module runtime failures; see [technical debt](../technical-debt.md).
