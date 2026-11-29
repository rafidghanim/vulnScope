# Data Model and Ownership

The main ownership boundary is a scan instance, so a site may have many independent historical scans.

```mermaid
classDiagram
    ScanHistory "1" o-- "0..*" ScanResult
    ScanResult "1" *-- "1" ScanTarget
    ScanResult "1" *-- "0..*" Endpoint
    ScanResult "1" *-- "0..*" Technology
    ScanResult "1" *-- "0..*" Finding
    ScanResult "1" *-- "0..*" SecretCandidate
    ScanResult "1" *-- "0..*" FormInfo
    Finding "1" *-- "0..*" Evidence
    ScanResult --> ScanPolicy
    ScanResult --> TlsMetadata
    VulnerabilityDefinition --> DetectionRule
    VulnerabilityDefinition --> VersionRule
```

```text
Origin / site
  └── ScanResult (unique scan ID and timestamp)
      ├── Endpoint
      ├── Technology
      ├── Finding ── Evidence
      ├── SecretCandidate
      └── FormInfo
```

Two `ScanResult` objects for the same origin are never merged. Page query services select by `scanId`, so a matching path on two sites (or on two historical scans of one site) remains independent.

## Core models

### ScanTarget

Stores the target URL recorded for the assessment. `UrlValidator` validates live input before it is created.

### ScanContext

Mutable, transient working state owned by `ScanEngine`. It carries raw bounded `HttpResponseData`, endpoints, forms, technologies, policy, metadata, and sanitized secret candidates. Controllers and persistence do not consume it. `primaryResponse()` is the first collected response.

### ScanResult

Durable completed snapshot with ID, target, timestamp, HTTP status, duration, origin, policy/counters, endpoints, technologies, findings, forms, TLS metadata, and secret candidates. It does not contain response bodies. `vulnerabilities` is a legacy field retained for old history/report compatibility.

### Endpoint

Represents one method/path identity plus full canonical URI, normalized origin, parameter names, status, content type, depth, source, discovery page, and observed URL examples. See [endpoint architecture](endpoint-architecture.md).

### Technology

Contains name, optional observable version, category, confidence, and evidence strings. `merge` combines evidence by technology name, fills a missing version, and adds a bounded independent-evidence bonus.

### Finding and Evidence

`Finding` is an observed result; `VulnerabilityDefinition` is a reusable rule. A finding carries `scanId`, origin, endpoint, optional parameter/technology, category, severity, CVSS metadata, confidence, status, description, recommendation, CWE/reference lists, and sanitized evidence. Automated states are `POTENTIAL`, `LIKELY`, or `INFORMATIONAL`; manual workflows may assign `FALSE_POSITIVE` or `MANUALLY_CONFIRMED`.

### SecretCandidate and PatternMatch

`PatternMatch` is ephemeral and briefly contains a raw regex capture. `SecretExposureScanner` immediately creates a `SecretCandidate` containing only a mask, SHA-256 fingerprint, sanitized snippet, source locations, ownership, severity, and confidence. `PatternMatch` is never part of `ScanResult`.

### VulnerabilityDefinition

The parsed rule dataset model: identity, category, severity/CVSS, optional product/CWE/references/version constraints, `DetectionRule`, recommendation, and tags. A definition is not a finding.

### ScanPolicy

Encapsulates bounded pages, depth, requests, delay, origin/subdomain behavior, and redirects. Numeric setters clamp values to defensive ranges.

## Origin versus scan identity

`origin` groups a result for display; `scanId` identifies one assessment. The normalized origin removes path, query, fragment, and default ports, but keeps scheme and non-default ports. History restoration backfills missing ownership fields from older JSON without merging records.
