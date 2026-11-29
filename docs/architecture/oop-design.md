# OOP Patterns and SOLID Boundaries

VulnScope uses object-oriented boundaries to keep JavaFX, orchestration, analysis, and data access independently understandable.

## Encapsulation

Domain models keep fields private and expose controlled accessors. Collection setters/copy constructors generally copy input, and collection getters frequently return empty/copy views. `ScanPolicy` clamps numeric bounds; `Technology.merge` controls confidence/evidence merging; `PatternMatch` protects its raw value with a sanitized `toString`.

## Abstraction and inheritance

`TechnologyDetector` is an abstract detector with `HeaderTechnologyDetector`, `HtmlTechnologyDetector`, and `CookieTechnologyDetector` subclasses. `TechnologyDetectionService` invokes them polymorphically. This family is retained but is not the current `ScanEngine` fingerprint path.

`DatasetScannerModule` is the active inheritance use: concrete security-header, cookie, disclosure, TLS, safe-HTTP, and technology modules supply configuration while the base owns tag lookup and detection delegation.

## Interfaces and strategy

- `ScannerModule`: scan-analysis strategy.
- `DetectionMatcher`: vulnerability detection strategy selected by `DetectionType`.
- `ContentPatternMatcher`: textual pattern-analysis strategy.
- `VulnerabilityRepository`, `FingerprintRepository`, `SecretPatternRepository`: data-access boundaries.
- `Exportable`: report format strategy.
- `ScanObserver`: progress callback boundary.
- `VulnerabilityFeed`: future feed boundary; no implementation currently exists.

`ScannerModuleRegistry` and `DetectionEngine` invoke these abstractions polymorphically. Adding an ordinary module or matcher does not require a giant switch in `ScanEngine`.

## Composition

`ServiceRegistry` composes the application graph. `ScanEngine` composes collection, crawler, fingerprint, module, finding, and HTML-analysis services. `SecretExposureScanner` composes a matcher, redactor, and confidence calculator. Composition is preferred when behavior is independent; inheritance is used only for shared detector/module contracts.

## Repository pattern

JSON adapters implement repository interfaces and publish immutable snapshots after reload. Scan code queries definitions without knowing how files were discovered. `JsonVulnerabilityRepository` additionally combines bundled and per-user sources.

## Observer/property concepts

`ScanObserver` reports service progress without JavaFX. `ScanController` adapts it to a JavaFX `Task`. `ScanSelectionContext` exposes JavaFX properties so page controllers share selected scan/origin/endpoint state without static globals.

## Responsibility and dependency principles

- Single responsibility: HTTP, crawl, HTML parsing, matching, deduplication, history, reporting, and UI projection have separate classes.
- Open/closed: dataset entries, scanner strategies, matchers, repositories, and exporters have explicit extension seams, although registration remains explicit.
- Dependency inversion: high-level orchestration receives collaborators through constructors; repository and matcher contracts hide concrete implementations.
- Interface segregation: small interfaces describe one capability instead of a universal scanner API.

Known exceptions and imperfect boundaries (such as fixed exporter registration, duplicate controller projection logic, and coexisting legacy paths) are recorded in [technical debt](../technical-debt.md).
