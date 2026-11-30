# Known Limitations

- Technology fingerprinting is probabilistic; headers/content may be hidden, spoofed, proxied, or ambiguous.
- CVE correlation requires an observable exact technology name and version. It does not prove configuration, reachability, or exploitability.
- Distribution backported patches can make an upstream version appear affected when it is patched.
- `VersionUtil` handles numeric dotted versions and simple constraints, not full semantic versions, vendor epochs, prerelease ordering, or package revisions.
- The bundled vulnerability dataset is a small educational snapshot with no current NVD, OSV, CISA KEV, or GitHub advisory synchronization.
- The crawler parses static HTML and does not execute JavaScript, render single-page-app routes, authenticate, or submit forms.
- Stylesheet resources are discovered but not generally queued; source maps are retrieved only when naturally linked/referenced.
- Scope is same-origin by default but there is no full user-editable scope-rule UI.
- Secret regex detection can produce false positives and miss encoded, split, encrypted, or dynamically constructed values.
- Raw candidate strings briefly exist in JVM memory and cannot be guaranteed zeroized; they are excluded from persistent models.
- Pattern timeout enforcement is cooperative through a guarded character sequence, not process-level regex isolation.
- Invalid TLS aborts requests; certificate metadata is primarily available for successful validated sessions.
- Response text is decoded as UTF-8 and truncation at 2 MB is not explicitly marked.
- History migration is best-effort ownership restoration, not versioned schema migration.
- Reports support TXT and JSON only. JSON mirrors `ScanResult`; PDF, HTML, and SARIF are absent.
- `VulnerabilityFeed` is only an extension interface; no remote feed implementation exists.
- Reflection probing is not implemented in the current scan pipeline.
- No plugin discovery system dynamically loads modules at runtime.

All findings require manual verification.
