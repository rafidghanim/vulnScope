# Adding a Technology Fingerprint

Technology fingerprints are entries in `src/main/resources/data/fingerprints.json`. The active `FingerprintEngine` evaluates them; no new Java detector subclass is needed.

## Minimum example

```json
{
  "technology": "ExampleFramework",
  "type": "FRAMEWORK",
  "rules": [
    {
      "source": "HEADER",
      "header": "X-Powered-By",
      "pattern": "ExampleFramework/?([0-9]+(?:\\.[0-9]+)+)?",
      "confidence": 90,
      "versionGroup": 1
    },
    {
      "source": "SCRIPT",
      "pattern": "example-framework(?:[.-]([0-9.]+))?\\.js",
      "confidence": 70,
      "versionGroup": 1
    }
  ]
}
```

## Steps

1. Choose a value from `TechnologyType` and a supported `FingerprintSource`.
2. Write a Java-compatible regex escaped for JSON.
3. Set confidence according to evidence strength. Direct versioned headers/generator tags are stronger than generic paths or cookie names.
4. Set `versionGroup` only when that capture group contains an actual observable version.
5. Run Maven resource processing or restart through `mvn javafx:run`, then use **Reload Datasets** for subsequent repository reads.
6. Add a focused `FingerprintEngineTest` using synthetic response data.

Cookie candidates contain only the cookie name plus `=`; values are deliberately discarded. Do not infer versions from cookies. Multiple rules for the same technology merge through `Technology.merge`, retain evidence, and add bounded confidence.

Expected result: the technology appears on scan and Technology pages for only the scan whose responses matched. Vulnerability matching can refer to the exact `technology` name.

See the complete [fingerprint schema reference](../reference/fingerprint-schema.md).
