# Future Development Roadmap

This roadmap is non-binding and does not imply that these features currently exist.

## Short term

- Prevalidate/precompile technology fingerprint regexes.
- Isolate non-cancellation scanner-module failures and surface module diagnostics.
- Add a persisted history schema version and migration tests.
- Add local HTTP-server tests for redirects, timeouts, body caps, OPTIONS, and cancellation.
- Consolidate repeated site/scan presentation queries.
- Mark truncated responses and honor declared safe character sets.

## Medium term

- Inject report-format registrations and add HTML/SARIF export.
- Add controlled vulnerability/fingerprint/secret dataset update/import workflows with signatures and rollback.
- Expand composite detection tests and detection-rule validation.
- Add an explicit editable scope/settings model, custom safe headers, and proxy support.
- Add a request/response metadata viewer that preserves redaction boundaries.
- Add CPE-based product normalization and richer version range semantics.

## Long term

- Implement opt-in, cached NVD, OSV, CISA KEV, and GitHub Security Advisory feed adapters behind repository/feed interfaces.
- Define a reviewed plugin API for scanner modules and datasets.
- Add authenticated scanning only with explicit authorization, secret-storage, and safety design.
- Add HTML/PDF reporting and richer dashboard analytics.
- Consider SQLite when migration, indexing, and larger histories justify the added dependency.
- Explore distributed execution only after scope, authorization, rate limiting, and audit controls are formalized.
