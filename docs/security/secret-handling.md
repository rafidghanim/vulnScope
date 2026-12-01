# Secret Handling

Secret reconnaissance is passive. It detects secret-like values in content already retrieved within `ScanPolicy`; it never validates or uses a candidate.

```mermaid
flowchart TD
    Body[Bounded HttpResponseData body] --> Eligible[Content type + size check]
    Eligible --> Regex[RegexSecretPatternMatcher]
    Regex --> Raw[Ephemeral PatternMatch raw capture]
    Raw --> Mask[SecretRedactor.mask]
    Raw --> Hash[SecretRedactor.fingerprint SHA-256]
    Raw --> Snippet[sanitizedSnippet masks all body candidates]
    Mask --> Candidate[SecretCandidate]
    Hash --> Candidate
    Snippet --> Candidate
    Candidate --> Finding[Finding + CONTENT_PATTERN evidence]
    Candidate --> Result[ScanResult]
    Finding --> Result
    Result --> GUI[GUI]
    Result --> History[history.json]
    Result --> Reports[TXT / JSON]
```

## Where raw data exists

Raw response bodies live in `ScanContext.responses` while a scan runs. `RegexSecretPatternMatcher` creates `PatternMatch` objects whose `rawValue` exists briefly in memory. `SecretExposureScanner` reads it to compute mask, SHA-256 fingerprint, confidence, and location.

Raw bodies and `PatternMatch` are not copied to `ScanResult`. They are therefore not serialized by history or JSON report exporters. Java cannot guarantee immediate memory zeroization for immutable strings; the design minimizes lifetime and reachability rather than claiming cryptographic erasure.

## Redaction

`SecretRedactor.mask` shows at most a small prefix and suffix. Values shorter than 12 characters expose at most two characters on each side; longer values expose at most four. The hidden section is at least four asterisks.

`sanitizedSnippet` takes a short context window, replaces every candidate value found in that response with its mask, removes newlines, then applies `EvidenceSanitizer` for generic credential/cookie assignments. Sanitization occurs before the snippet is stored.

## Fingerprinting and deduplication

`SecretRedactor.fingerprint` computes hexadecimal SHA-256. `SecretExposureScanner` groups by that digest across responses and records multiple source URLs/evidence entries in one candidate/finding. The digest is internal identity, not reversible validation and not displayed as a credential.

Currently, if the same raw value matches different pattern definitions, grouping by digest retains the first candidate’s pattern metadata. See technical debt for that trade-off.

## Confidence

`SecretConfidenceCalculator` starts at 10 and adjusts:

- recognized/nonblank identifier: +35;
- quoted match: +20;
- length at least 16: +15;
- JavaScript, JSON, configuration, or source map: +10;
- Shannon entropy at least 3.2: +10;
- known placeholder or six-plus `x` characters: −30;
- nearby example/sample/dummy/test marker: −20.

The result is clamped to 0 to 100. Entropy alone never creates a finding; a configured regex must match first.

## Eligible content

The scanner accepts HTML, JavaScript, JSON, plain text, and XML MIME types. `.js`, `.json`, and `.map` paths receive compatible fallback handling, including `application/octet-stream` for those extensions. Arbitrary binary types and bodies larger than 2,000,000 UTF-8 bytes are skipped. Identical bodies reuse pattern matches within one scanner run.

## Logging and object rendering

Logs identify pattern IDs and sanitized errors only. HTTP logs omit query strings and bodies. Cookie evidence retains name/attributes while masking value. `PatternMatch.toString` and `SecretCandidate.toString` are sanitized. Do not add raw values to exceptions, logger arguments, `Evidence`, DTOs, JavaFX properties, or report templates.

`SecretPersistenceIntegrationTest` is the end-to-end guard: scan → finding → report → persist → reload must not contain raw dummy fixtures.
