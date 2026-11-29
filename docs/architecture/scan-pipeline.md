# Scan Pipeline

`ScanEngine.scan` is synchronous service code. `ScanController` runs it on a JavaFX `Task`, so this lifecycle never blocks the JavaFX Application Thread.

```mermaid
flowchart TD
    Input[Target text] --> Validate[UrlValidator.validate]
    Validate --> Primary[HttpService GET]
    Primary --> Context[ScanContext]
    Context --> Crawl[CrawlerService.crawl]
    Crawl --> Responses[Bounded responses + endpoints + forms]
    Responses --> Fingerprint[FingerprintEngine.detect]
    Fingerprint --> Passive[PASSIVE + CONFIGURATION modules]
    Passive --> Safe[SAFE_ACTIVE modules]
    Safe --> Tech[TECHNOLOGY modules]
    Tech --> Dedup[FindingEngine.deduplicateAndPrioritize]
    Dedup --> Result[ScanResult]
    Result --> Save[HistoryService.save]
    Result --> UI[JavaFX tables/details]
    Result --> Export[ReportService]
```

## Stage contract

| Stage | Input | Output / mutation | Failure behavior | Extension point |
|---|---|---|---|---|
| Validation | raw target string | validated `URI` | `InvalidTargetException` | change `UrlValidator` tests with any policy change |
| Primary collection | URI, method, `ScanPolicy` | `HttpResponseData` | readable `ScanException` for DNS, timeout, TLS, connection, or I/O | replace/inject HTTP service only with equivalent safety limits |
| Context creation | target, policy, primary response | one scan-ID-owned `ScanContext` | not externally visible | add transient analysis state to `ScanContext` only when several stages need it |
| Crawling | context, observer, cancellation supplier | responses, endpoints, forms, metadata, counters | root failures propagate; queued endpoint failures are skipped | `HtmlAnalysisService` and bounded discovery methods |
| Fingerprinting | collected responses, JSON definitions | merged `Technology` observations | bad repository load yields no fingerprints; malformed runtime regex may throw | `fingerprints.json`, `FingerprintRepository` |
| Modules | complete context | candidate `Finding` list; secret module also sets sanitized candidates | current registry propagates module exceptions | `ScannerModule` + registry |
| Definition matching | tagged definitions, matchers, context | findings with evidence and ownership | unsupported detection type is skipped | `DetectionMatcher`, `DetectionType`, schema/validator |
| Finding engine | candidate findings | deduplicated, risk-sorted findings | pure in-memory operation | adjust key/score only with regression tests |
| Result assembly | context and counters | persisted `ScanResult` snapshot | no raw responses copied | add durable fields with Gson compatibility in mind |

## Progress and cancellation

`ScanObserver.onProgress` receives `ScanPhase`, normalized progress, request count, and pages crawled. The engine checks cancellation before major phases; the crawler also checks before requests and turns interrupted rate delays into `ScanException`. `ScanController` passes `Task::isCancelled`, enables **Cancel Scan**, and restores controls in task callbacks.

Phases currently reported are Connecting, Fetching target, Discovering endpoints, Fingerprinting technologies, Running passive checks, Running safe checks, Matching vulnerability definitions, Generating findings, Complete, and Cancelled. The ordering of callbacks in code is authoritative.

## Offline demo

`demoScans` creates two separate `ScanResult` objects without network access. `test.local` exercises HTML discovery, a JavaScript response, technology/CVE matches, security checks, and sanitized secret findings. `demo.local` provides an independent older scan with nginx, `/admin`, and `/robots.txt`. Both pass through the real fingerprint, module, matcher, finding, history, and report paths.
