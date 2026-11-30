# Adding a Scanner Module

Use a `ScannerModule` when an analysis consumes the existing `ScanContext` and produces findings. Do not add vulnerability-specific branching to `ScanEngine`.

## Minimum implementation

Create `src/main/java/com/vulnscope/scanner/ExampleScanner.java`:

```java
package com.vulnscope.scanner;

import com.vulnscope.model.*;
import java.util.List;

public final class ExampleScanner implements ScannerModule {
    @Override public String getName() { return "Example Scanner"; }

    @Override public ModuleCategory getCategory() {
        return ModuleCategory.PASSIVE;
    }

    @Override public List<Finding> scan(ScanContext context) {
        HttpResponseData primary = context.primaryResponse();
        if (primary == null || !primary.getBody().contains("observable-marker")) {
            return List.of();
        }
        Finding finding = new Finding();
        finding.setDefinitionId("VULNSCOPE-EXAMPLE-001");
        finding.setTitle("Potential Example Observation");
        finding.setCategory(VulnerabilityCategory.INFORMATION_DISCLOSURE);
        finding.setSeverity(Severity.LOW);
        finding.setConfidence(70);
        finding.setTarget(context.getTarget().getUrl());
        finding.setEndpoint(primary.getUrl().toString());
        finding.setOrigin(context.getTarget() == null ? null :
                com.vulnscope.util.OriginUtil.normalizeOrigin(primary.getUrl()));
        finding.setScanId(context.getScanId());
        finding.setStatus(FindingStatus.POTENTIAL);
        finding.setDescription("An observable marker was present in an already-fetched response.");
        finding.setRecommendation("Review whether the marker should be public.");
        finding.setEvidence(List.of(new Evidence(
                EvidenceType.HTML, primary.getUrl().toString(),
                "observable-marker", "Static content contained the configured marker.")));
        return List.of(finding);
    }
}
```

Prefer data-driven definitions and `DatasetScannerModule` when an existing `DetectionType` can express the rule. A custom module is appropriate for algorithms requiring more than one generic matcher.

## Registration

Add the instance to the `ScannerModuleRegistry(List.of(...))` construction in `ServiceRegistry`. Registration order controls order within its `ModuleCategory`; `ScanEngine` controls category phase order.

## Evidence and ownership rules

- Set `scanId`, `origin`, `target`, and the exact source endpoint.
- Use an existing `EvidenceType`, or add one only if the source is genuinely new.
- Sanitize header/cookie/content values with `EvidenceSanitizer` or a specialized redactor before they enter `Evidence`.
- Never include full response bodies or raw credentials.
- Use `POTENTIAL`/`LIKELY`/`INFORMATIONAL`; do not auto-confirm a vulnerability.
- Honor thread interruption inside expensive loops.

`FindingEngine` later deduplicates on `definitionId + endpoint + parameter`, merges independent evidence, and sorts risk. Choose deterministic values accordingly.

## Test

Create `src/test/java/com/vulnscope/scanner/ExampleScannerTest.java`. Build a small `ScanContext` with a synthetic `HttpResponseData`, invoke `scan`, and assert title, ownership, status, confidence, and sanitized evidence. Add a negative case and a cancellation/performance case when relevant.

Expected result: after registration, the module appears in logs and its findings flow automatically into `ScanResult`, scoped Findings, history, and TXT/JSON reports. A new special GUI page is unnecessary unless the module introduces a new domain projection.
