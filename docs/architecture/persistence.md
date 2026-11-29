# Persistence

VulnScope persists history as JSON. The default file is:

```text
~/.vulnscope/history.json
```

`HistoryService(Path)` permits tests or embedded callers to select a different file.

## Lifecycle

```mermaid
flowchart LR
    Result[ScanResult] --> Save[HistoryService.save]
    Save --> Temp[history.json.tmp]
    Temp --> Move[atomic replace when supported]
    Move --> File[history.json]
    File --> Load[HistoryService.load]
    Load --> Restore[restoreOwnership]
    Restore --> Pages[Dashboard / scoped pages / reports]
```

`save` loads existing history, replaces an entry with the same scan ID, prepends the new result, limits history to 200 records, writes a sibling temporary file, and atomically replaces the destination when the filesystem supports it. `deleteById` removes a record and rewrites only after confirmation in `HistoryController`.

## Serialized shape

The root `ScanHistory` object contains `scans`. Each `ScanResult` owns its target, origin, timestamp/status/counters, policy, endpoints, technologies, findings/evidence, forms, TLS metadata, sanitized secret candidates, and the legacy vulnerability list. Gson uses `LocalDateTimeAdapter` and `UriAdapter` so Java time and URI values are strings rather than reflective JDK internals.

Raw `HttpResponseData` is not part of `ScanResult`; full bodies, Authorization headers, and response cookies therefore are not written by history. A `SecretCandidate` contains `maskedValue` and an irreversible fingerprint, never its raw regex capture.

## Compatibility behavior

There is no explicit persisted schema-version field or migration framework. `restoreOwnership` provides best-effort compatibility with records created before site ownership was added:

- derives `ScanResult.origin` from its target when missing;
- derives each endpoint origin and initializes observed URLs;
- restores finding and secret-candidate scan IDs/origins;
- restores a candidate’s source URL list.

Historical scans remain separate because the root stores independent results and queries select by scan ID. Corrupt or unreadable JSON is logged and presented as empty history rather than crashing the UI.

## User vulnerability imports

Imported vulnerability JSON is a separate persistence concern. `JsonVulnerabilityRepository` copies a validated file to `~/.vulnscope/vulnerabilities/<definition-id>.json`. Reload combines bundled resources and that directory. Fingerprints and secret patterns currently load only from bundled classpath resources and have no import path.
