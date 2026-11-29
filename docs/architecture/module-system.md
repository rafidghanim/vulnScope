# Scanner Module System

`ScannerModule` is the primary finding-analysis extension point:

```java
String getName();
ModuleCategory getCategory();
List<Finding> scan(ScanContext context);
```

Modules inspect a fully collected `ScanContext`; they do not receive controllers. `ServiceRegistry` creates an ordered immutable list inside `ScannerModuleRegistry`.

```mermaid
sequenceDiagram
    participant E as ScanEngine
    participant R as ScannerModuleRegistry
    participant M as ScannerModule
    participant F as FindingEngine
    E->>R: runCategories(PASSIVE, CONFIGURATION)
    loop registered modules in order
        R->>M: scan(context)
        M-->>R: candidate findings
    end
    E->>R: runCategories(SAFE_ACTIVE)
    E->>R: runCategories(TECHNOLOGY)
    E->>F: deduplicateAndPrioritize(all candidates)
    F-->>E: final findings
```

## Registration and order

The registry order in `ServiceRegistry` is:

1. security headers;
2. cookie security;
3. information disclosure;
4. directory listing;
5. error disclosure;
6. mixed content;
7. source comments;
8. secret exposure;
9. safe HTTP checks;
10. TLS checks;
11. technology/version correlation.

`ScanEngine` runs categories in order (PASSIVE and CONFIGURATION, then SAFE_ACTIVE, then TECHNOLOGY) instead of calling `runAll`. Final sorting is based on severity weight × confidence.

## Dataset-backed modules

Most modules extend `DatasetScannerModule`. A subclass supplies a display name, `ModuleCategory`, and a definition tag. The base class obtains matching definitions with `VulnerabilityRepository.findByTag` and delegates them to `DetectionEngine`.

`DetectionEngine` chooses the first registered `DetectionMatcher` whose `supports` method accepts the definition’s `DetectionType`. It converts a successful `DetectionResult` into a scan-owned `Finding`. `CompositeMatcher` delegates nested rules to the basic matcher list and combines them using `ALL` or `ANY`.

## Secret module

`SecretExposureScanner` is intentionally not dataset-backed through `VulnerabilityRepository`. It composes a `ContentPatternMatcher`, `SecretRedactor`, and `SecretConfidenceCalculator`, and reads already-fetched responses from context. See [secret handling](../security/secret-handling.md).

## Error handling

Repositories isolate malformed dataset entries during reload. Individual secret regex evaluation is guarded and logged by pattern ID. The current `ScannerModuleRegistry` itself does not catch a module’s unchecked exception; such an exception can abort the scan. This behavior is documented as technical debt.

For implementation instructions, see [adding a scanner module](../development/adding-scanner-module.md).
