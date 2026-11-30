# 0005: Site-scoped scan results

Status: Accepted

## Context

A global endpoint/finding list leaks unrelated target data and cannot represent historical changes for one site.

## Decision

Make `ScanResult` the ownership root for each scan instance. Store origin and scan ID on related objects, normalize endpoint identity as origin + path + method, and query UI tables by selected scan ID.

## Consequences

Sites, schemes, ports, and historical scans remain isolated. Cross-page navigation requires shared selection state, supplied by non-static JavaFX properties. Some ownership fields are redundant but make persisted attribution explicit and restorable.
