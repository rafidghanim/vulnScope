# Technical Debt

These are observed properties of the current code, not speculative feature requests.

## Fingerprint regexes compile during every scan

- Priority: High
- Current behavior: `FingerprintEngine` calls `Pattern.compile` inside nested definition/rule/response loops.
- Impact: repeated CPU cost and malformed dataset regexes can fail during scanning rather than reload.
- Improvement: validate sources/groups/confidence and publish precompiled fingerprint rules atomically, mirroring `JsonSecretPatternRepository`.

## Scanner module failures are not isolated

- Priority: High
- Current behavior: `ScannerModuleRegistry.runCategories` directly invokes modules without per-module exception handling.
- Impact: one unchecked module failure can abort an otherwise useful scan.
- Improvement: add a typed module execution result or sanitized per-module failure handling while preserving cancellation exceptions.

## Persistence lacks explicit schema versioning

- Priority: Medium
- Current behavior: history uses a `ScanHistory` envelope and best-effort `restoreOwnership`, but no format version/migration registry.
- Impact: larger model changes could make old files ambiguous or unreadable.
- Improvement: add a history schema version and tested sequential migrations before new incompatible fields.

## Controllers duplicate scan-list projection logic

- Priority: Medium
- Current behavior: Endpoint, Technology, Recon, and Findings controllers each format/select site/scan lists and apply local filters; navigation reloads history repeatedly.
- Impact: UI behavior can drift and controllers are larger than ideal.
- Improvement: introduce focused presentation/query adapters or shared cells without moving domain logic into JavaFX.

## Runtime vulnerability validation is a schema subset

- Priority: Medium
- Current behavior: `vulnerability-schema.json` documents a draft 2020-12 schema, while custom Java validation checks required fields, selected regexes, version operators, and CVSS.
- Impact: schema constraints such as unknown properties or certain enum/condition values are not uniformly enforced.
- Improvement: align schema and validator tests or adopt a lightweight schema validator deliberately.

## Fingerprint repository validation is shallow

- Priority: Medium
- Current behavior: only technology, type, and nonempty rules are checked.
- Impact: missing header names, invalid regexes, out-of-range confidence, and invalid version groups can surface late or silently degrade detection.
- Improvement: add a `FingerprintDefinitionValidator`, failed-count statistics, and invalid fixtures.

## Report registration is closed over a fixed map

- Priority: Low
- Current behavior: `ReportService` instantiates TXT/JSON exporters internally; `ScanController` separately defines FileChooser filters.
- Impact: adding a format requires editing two classes despite the `Exportable` interface.
- Improvement: inject an exporter registry containing extension and display metadata.

## HTTP text decoding and truncation metadata are limited

- Priority: Medium
- Current behavior: bodies are decoded as UTF-8 regardless of declared charset, and a capped body is not marked as truncated.
- Impact: pattern/HTML analysis can misread non-UTF-8 pages or imply a complete response.
- Improvement: parse safe supported charsets and record a truncation flag while retaining the 2 MB bound.

## TLS hostname metadata is coarse

- Priority: Medium
- Current behavior: a successful validated Java TLS session sets hostname match true; invalid TLS usually aborts before metadata is captured.
- Impact: the UI cannot provide detailed diagnostics for an invalid certificate while still refusing it.
- Improvement: preserve strict validation and add a separate opt-in diagnostic handshake design only after security review.

## Secret deduplication is value-only

- Priority: Low
- Current behavior: candidates group by SHA-256(raw value), so a value matching multiple pattern definitions retains the first pattern’s metadata.
- Impact: secondary classifications can be hidden.
- Improvement: decide whether identity should be fingerprint alone or `patternId + fingerprint`, and add cross-pattern regression tests.

## Legacy and current detection paths coexist

- Priority: Low
- Current behavior: `TechnologyDetector`/`TechnologyDetectionService` and `CVERepository`/`CVEMatcherService` remain beside the active data-driven path.
- Impact: newcomers may extend the wrong subsystem.
- Improvement: clearly deprecate or remove legacy classes after history/course compatibility requirements end.

## Test coverage gaps

- Priority: Medium
- Current behavior: core data, FXML routes, demo, persistence, and safety have tests, but live HTTP redirects/timeouts, every detection type/composite mode, controller filters, report failures, and cancellation races are not comprehensively covered.
- Impact: edge-case regressions may appear only in runtime testing.
- Improvement: add local in-process HTTP server tests and focused JavaFX/TestFX-style controller tests where stable.
