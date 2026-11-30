# 0007: Scanner-module strategy

Status: Accepted

## Context

Putting all detection logic in `ScanEngine` would create a large conditional orchestrator and make additions risky.

## Decision

Represent analyzers as `ScannerModule` strategies in an ordered registry. Use `DatasetScannerModule` for tag-routed generic definitions and composition for specialized modules such as secret exposure. Keep final deduplication in `FindingEngine`.

## Consequences

Modules are independently testable and the engine remains orchestration-focused. Registration is explicit in `ServiceRegistry`. Module failures are not currently isolated by the registry, and module/plugin discovery is compile-time rather than dynamic.
