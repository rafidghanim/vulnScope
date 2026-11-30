# Adding a Report Format

Implement the `Exportable` strategy in `src/main/java/com/vulnscope/service`:

```java
public final class ExampleReportExporter implements Exportable {
    @Override
    public void export(ScanResult result, Path output) throws IOException {
        Files.writeString(output, "Target: " + result.getTarget().getUrl(),
                StandardCharsets.UTF_8);
    }
}
```

Then:

1. add the extension/instance to `ReportService.exporters`;
2. add a matching extension filter in `ScanController.exportReport`;
3. render scan, origin, endpoint, finding, and evidence ownership accurately;
4. render only `SecretCandidate.maskedValue`, never an internal fingerprint as though it were the secret;
5. add an export test using a temporary directory and assert raw secret fixtures are absent.

The current registry is a fixed map, not runtime plugin discovery. PDF, HTML, and SARIF require a new exporter and any appropriate dependency; none are currently implemented.

Expected result: choosing a filename with the new extension selects the strategy, while unsupported extensions continue to raise `ReportExportException`.
