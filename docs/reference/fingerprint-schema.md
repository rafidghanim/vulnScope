# Technology Fingerprint Schema

The active fingerprint dataset is the JSON array at `src/main/resources/data/fingerprints.json`.

## Definition

```json
{
  "technology": "WordPress",
  "type": "CMS",
  "rules": [
    {
      "source": "META_GENERATOR",
      "pattern": "WordPress\\s*([0-9.]+)?",
      "confidence": 95,
      "versionGroup": 1
    },
    {
      "source": "HTML",
      "pattern": "/wp-(?:content|includes)/",
      "confidence": 75
    }
  ]
}
```

| Property | Meaning |
|---|---|
| `technology` | Required nonblank display/matching name. |
| `type` | Required `WEB_SERVER`, `PROGRAMMING_LANGUAGE`, `CMS`, `FRAMEWORK`, `DATABASE`, or `OTHER`. |
| `rules` | At least one rule; otherwise repository filtering removes the definition. |
| `source` | Candidate extraction source listed below. |
| `header` | Header name, required in practice for `HEADER`. |
| `pattern` | Java regex, evaluated case-insensitively and dot-all. |
| `confidence` | Evidence confidence. Current loader does not clamp/validate it; use 0–100. |
| `versionGroup` | Optional positive capture index containing an observable version. Invalid/out-of-range indexes simply yield unknown version. |

## Sources

- `HEADER`: every value of the named response header.
- `COOKIE`: cookie names only, transformed to `name=`; values are not supplied to the regex.
- `HTML`: complete bounded response body.
- `META_GENERATOR`: jsoup-selected `meta[name=generator]` content values.
- `SCRIPT`: `src` attributes of script elements.
- `STYLESHEET`: `href` attributes of link elements.
- `URL`: response URL string.

The engine examines all collected responses. Each successful rule creates an observation; observations merge case-insensitively by technology name. The first known version fills an unknown version, unique evidence is retained, and independent evidence can increase confidence by five points per merge up to 100.

## Validation behavior

`JsonFingerprintRepository` verifies only that technology, type, and a nonempty rule list exist. Regex syntax, source-specific fields, confidence bounds, and capture groups are not validated during reload. Regexes are currently compiled during detection, not repository load. Add/update regression tests before adding complex patterns; these are tracked limitations.

See [adding a fingerprint](../development/adding-technology-fingerprint.md).
