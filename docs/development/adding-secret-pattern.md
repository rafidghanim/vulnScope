# Adding a Secret Pattern

Secret patterns live in `src/main/resources/data/patterns/secrets.json`. They detect potential exposure only. VulnScope never validates, reuses, transmits, or authenticates with captured values.

## Minimum working pattern

```json
{
  "id": "SECRET-EXAMPLE-API-KEY",
  "name": "Potential example API key",
  "category": "SECRET_EXPOSURE",
  "severity": "HIGH",
  "regex": "(?i)\\b(example_api_key)\\b[\\\"']?\\s*[:=]\\s*[\\\"']([A-Za-z0-9_-]{16,64})[\\\"']",
  "identifierGroup": 1,
  "secretGroup": 2,
  "enabled": true
}
```

The test string `example_api_key = "EXAMPLE_NOT_REAL_123456"` is intentionally dummy data.

## Pattern families

- GitHub-style token: match the documented token prefix and capture the entire dummy token as `secretGroup`; use `identifierGroup: 0`.
- AWS access key: require the recognizable prefix and exact length; do not add code that calls AWS.
- JWT: require three base64url-like segments; treat it as a potential token, not proof of validity.
- Generic API key: capture both assignment identifier and value, with a length floor.
- Private key marker: match only the `BEGIN ... PRIVATE KEY` marker if you do not need the entire block; never store a private-key body.
- Database URI: if added, capture/redact only the credential component and make the identifier a scheme/type, not a full URI containing credentials.

## Validation lifecycle

`JsonSecretPatternRepository.reload` checks schema version 1, field JSON types, required strings, known severity, duplicate IDs, regex syntax, and capture indexes. It compiles each regex once and publishes only enabled valid definitions. A bad entry logs its pattern ID and reason but does not remove valid entries.

`identifierGroup` may be 0, which makes the pattern name the identifier. `secretGroup` must be at least 1 and no greater than the compiled regex group count. Non-capturing groups `(?:...)` do not change indexes.

## Performance and safety checklist

- Anchor or bound repeated sections; avoid nested ambiguous quantifiers.
- Set explicit value length limits.
- Test representative large non-matching input.
- Never include a real credential in source or tests.
- Assert that `SecretCandidate`, evidence, report text, and history do not contain the raw fixture value.
- Remember the matcher caps each pattern at 100 matches and uses a cooperative one-second guard, but safe regex design remains required.

After editing the bundled resource, rebuild/copy resources and choose **Reload Datasets**. There is currently no secret-pattern file importer. Add tests similar to `SecretPatternRepositoryTest`, `SecretExposureScannerTest`, and `SecretPersistenceIntegrationTest`.

See [secret pattern schema](../reference/secret-pattern-schema.md) and [secret handling](../security/secret-handling.md).
