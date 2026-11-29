# Reporting

`ReportService` selects an `Exportable` implementation by the chosen file extension. The current map supports:

- `.txt`: `TextReportExporter`;
- `.json`: `JsonReportExporter`.

`ScanController` owns the JavaFX `FileChooser`; exporters contain no JavaFX code.

## TXT rendering

The text report includes target/timing/counters, technologies, TLS metadata, endpoints, sensitive-data recon, findings/evidence/recommendations/references, legacy CVE entries, and a manual-verification disclaimer. Secret recon renders masked values and normalized source paths only.

## JSON rendering

The JSON exporter serializes the entire `ScanResult` using the same URI/time adapters as history. Its safety depends on the model boundary: responses and `PatternMatch` are absent, and `SecretCandidate` is sanitized before it enters the result.

## Failure behavior

Unsupported extensions and I/O errors become `ReportExportException`, which the controller presents as a readable alert. Exporters do not catch filesystem errors internally.

## Extension point

`Exportable` is the format strategy contract. The current `ReportService` map is hard-coded, so a new implementation must also be added to that map and to the FileChooser filters. See [adding a report format](../development/adding-report-format.md). PDF, HTML, and SARIF are not implemented.
