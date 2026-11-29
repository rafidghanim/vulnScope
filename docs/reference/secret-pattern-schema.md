# Secret Pattern Schema

The bundled document is `src/main/resources/data/patterns/secrets.json`:

```json
{
  "schemaVersion": 1,
  "patterns": [
    {
      "id": "SECRET-GENERIC-CREDENTIAL",
      "name": "Potential exposed credential or API secret",
      "category": "SECRET_EXPOSURE",
      "severity": "HIGH",
      "regex": "...",
      "identifierGroup": 1,
      "secretGroup": 2,
      "enabled": true
    }
  ]
}
```

## Document fields

`schemaVersion` is required and must equal 1. `patterns` must be an array. A document-level problem results in no published patterns and increments the failed count.

## Pattern fields

| Field | Required type | Semantics |
|---|---|---|
| `id` | string | Unique ID used in candidates/findings/logs. |
| `name` | string | Human-readable potential exposure type. |
| `category` | string | Required metadata; bundled entries use `SECRET_EXPOSURE`. It is not converted to `VulnerabilityCategory` by the repository. |
| `severity` | enum string | `INFO`, `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`. |
| `regex` | string | Java regular expression compiled once during reload. |
| `identifierGroup` | integer | 0 uses pattern name; otherwise a valid capture-group index. |
| `secretGroup` | integer | Capture group containing sensitive candidate text; must be 1..group count. |
| `enabled` | boolean | Valid false entries remain unpublished; valid true entries are scanned. |

All fields are required by runtime shape validation. Empty identifiers/names/categories/regexes, duplicate IDs, unknown severities, invalid regexes, and nonexistent capture groups reject only that entry.

## Compilation and evaluation

`JsonSecretPatternRepository.reload` compiles `Pattern` once and stores it in the transient `compiledPattern` field. `RegexSecretPatternMatcher` reuses it for responses. It limits each pattern to 100 results and wraps input with a cooperative one-second/interruption guard. A failed pattern logs only its ID and sanitized reason.

Capture indexes are derived from `compiled.matcher("").groupCount()`. Use non-capturing `(?:...)` groups where grouping should not affect indexes.

## Matching is not validation

A regex match creates an ephemeral `PatternMatch`; it does not prove a valid credential. `SecretExposureScanner` masks and fingerprints immediately, then scores context. Placeholder-like values remain visible as low-confidence masked findings rather than being silently discarded.

See [adding a secret pattern](../development/adding-secret-pattern.md) and [secret handling](../security/secret-handling.md).
