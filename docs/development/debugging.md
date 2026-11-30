# Debugging

## Read the root cause first

JavaFX event-dispatch stacks are long. Find the deepest `Caused by:` section and the first VulnScope class/frame. `MainController` logs the FXML resource name when a route fails, and HTTP/dataset/module logs identify the current operation without logging bodies or secrets.

## FXML loading failures

Check:

- resource path spelling and leading `/fxml/`;
- no `fx:controller` when `FXMLLoader.setController` is used;
- each `fx:id` matches an `@FXML` field type;
- each `onAction="#method"` resolves to an `@FXML` controller method;
- imported JavaFX classes exist;
- XML escapes such as `&amp;` are valid;
- nested values match the property type.

Locate suspicious placeholders:

```bash
grep -Rni 'placeholder=' src/main/resources/fxml
```

`TableView.placeholder` and `ListView.placeholder` require a `Node`. Use nested `<placeholder><Label .../></placeholder>`, not `placeholder="text"`. Run:

```bash
mvn -Dtest=ResourceIntegrityTest,NavigationFxmlSmokeTest test
```

## JavaFX thread violations

UI controls may be changed only on the JavaFX Application Thread. Scanning belongs in `Task.call`; task callbacks and bound task properties update UI safely. If an independent background callback must touch controls, use `Platform.runLater`, but first prefer `Task.updateMessage`, `updateProgress`, or observable task properties.

Symptoms include `Not on FX application thread`, frozen controls, or stale progress. Confirm no controller calls `ScanEngine.scan` directly from an event handler outside its task wrapper.

## HTTP and scan failures

- DNS, refusal, timeout, TLS, malformed redirect, and response I/O are converted to `ScanException`.
- Invalid certificates are not bypassed; failure before a validated session is expected.
- A queued endpoint fetch failure is skipped by the crawler; primary target failure aborts the scan.
- Check `ScanPolicy` limits before interpreting an undiscovered endpoint as a parser error.
- Cancellation is cooperative. Inspect `Task.isCancelled`, thread interruption, crawler request boundaries, and delayed sleeps.

Never log response bodies, Authorization values, full Set-Cookie values, `PatternMatch.getRawValue`, or raw exception messages containing input secrets.

## Dataset failures

Settings shows current counts; repository logs identify rejected files/pattern IDs.

- Vulnerability definitions: check required fields, enum spelling, detection-specific fields, regex syntax, and version operators. Runtime validation is `VulnerabilityDefinitionValidator`; the schema file is documentation/tooling, not executed by a JSON Schema library.
- Fingerprints: the repository filters entries missing technology/type/rules; `FingerprintEngine` currently compiles rule regexes during detection.
- Secret patterns: verify document `schemaVersion: 1`, JSON field types, unique ID, known severity, regex syntax, and capture indexes. Patterns compile once per reload.
- Bundled resource edits must be copied into `target/classes`; use `mvn resources:resources` or restart the Maven run before reload.

## Persistence problems

The default file is `~/.vulnscope/history.json`. `HistoryService.load` logs and returns an empty list on invalid JSON. Inspect a copy (not the only user file) and check ISO timestamps and URI strings. Ownership restoration can fill missing scan IDs/origins but is not a general schema migration engine.

Writes use `history.json.tmp` before replacement. Filesystem permissions or an invalid parent path surface as save errors in the controller.

## Secret-safety diagnosis

Use dummy input only. Trace the boundary:

```text
PatternMatch raw value → SecretRedactor → SecretCandidate/Finding → report/history
```

If a raw fixture appears after the scanner, treat it as a security regression. Run `SecretPersistenceIntegrationTest`. `PatternMatch.toString` and `SecretCandidate.toString` must remain safe.

## Missing resources after packaging

Inspect Maven output or the JAR:

```bash
jar tf target/vulnscope-1.0.0.jar | grep -E 'fxml|data|schema|css'
```

Use classpath access (`getResource`/`getResourceAsStream`) for bundled files; source-tree paths do not exist inside a packaged JAR.
