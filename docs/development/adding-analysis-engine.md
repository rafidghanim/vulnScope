# Adding an Analysis Engine

"Analysis engine" can mean three different extensions in this codebase. Choose the smallest stable contract.

## Findings over existing scan data

Implement `ScannerModule`. This is the preferred option for a new analyzer that consumes headers, bodies, endpoints, forms, TLS metadata, or technologies and emits findings. Follow [adding a scanner module](adding-scanner-module.md).

## New data-driven detection strategy

Implement `DetectionMatcher` when vulnerability JSON needs a new `detection.type`:

```java
public final class ExampleMatcher implements DetectionMatcher {
    @Override public boolean supports(DetectionType type) {
        return type == DetectionType.EXAMPLE;
    }

    @Override public DetectionResult evaluate(
            VulnerabilityDefinition definition, ScanContext context) {
        // Inspect existing context only and return sanitized evidence.
        return DetectionResult.noMatch();
    }
}
```

This change is intentionally broader. Add the enum constant to `DetectionType`, model fields to `DetectionRule` if required, validation to `VulnerabilityDefinitionValidator`, the allowed value/fields to `vulnerability-schema.json`, the matcher to `ServiceRegistry` before `CompositeMatcher` is created, reference docs, and positive/negative tests. `CompositeMatcher` receives the basic matcher list, so registration must include the strategy there too.

## New content-pattern category

Implement `ContentPatternMatcher` and inject it into a scanner module. `RegexSecretPatternMatcher` is the current example. Keep raw match models ephemeral and sanitize before returning persistent domain output.

## Engine requiring new collection data

If existing `ScanContext` data is insufficient:

1. define a focused model for the transient observation;
2. create a service that collects it within `ScanPolicy` and safe-method constraints;
3. add the service to `ServiceRegistry` and inject it into `ScanEngine`;
4. call it at one explicit orchestration stage;
5. persist only durable sanitized output in `ScanResult`;
6. expose it through a query service/controller projection if needed.

This is the only case that should alter `ScanEngine`, and the change should only handle orchestration without detection-specific conditionals. Add cancellation, progress, scope, serialization, history restoration, report, and integration tests as applicable.

Expected result: dependencies still point from controller to service to domain/repository infrastructure; no scanner depends on JavaFX, and no new engine can bypass HTTP safety limits implicitly.
