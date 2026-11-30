# Testing

Run all tests with:

```bash
mvn clean test
```

Run one class while iterating:

```bash
mvn -Dtest=EndpointOwnershipTest test
```

## Current test coverage

| Area | Tests |
|---|---|
| URL/version/severity | `UrlValidatorTest`, `UrlNormalizerTest`, `VersionUtilTest`, `SeverityTest` |
| endpoint ownership | `EndpointOwnershipTest` |
| HTML discovery | `HtmlAnalysisServiceTest` |
| current fingerprints | `FingerprintEngineTest` |
| retained detector polymorphism | `TechnologyDetectionServiceTest` |
| vulnerability loading/matching | `VulnerabilityRepositoryTest`, `DetectionMatcherTest` |
| finding aggregation | `FindingEngineTest` |
| secret repository/utilities/scanner | `SecretPatternRepositoryTest`, `SecretUtilitiesTest`, `SecretExposureScannerTest` |
| persistence/report safety | `HistoryAndReportServiceTest`, `SecretPersistenceIntegrationTest` |
| full offline orchestration | `ScanEngineDemoTest` |
| FXML/resources | `ResourceIntegrityTest`, `NavigationFxmlSmokeTest` |

The malformed-pattern fixture is `src/test/resources/data/patterns/secrets-invalid.json`.

## Test styles

- Unit tests instantiate small domain objects and call one service/strategy.
- Repository tests use bundled or temporary JSON and confirm bad entries do not prevent valid loads.
- Ownership tests construct multiple scans/origins and assert scan-ID isolation.
- Integration tests run the offline pipeline through result → report → history → reload.
- Resource tests parse every FXML file and reject string-valued `placeholder` attributes.
- Navigation smoke tests initialize JavaFX and invoke every `MainController` route. They are opt-in and skip unless `-DrunFxSmoke=true` is supplied.

## Regression-test rule

Every fixed parsing, matching, serialization, scoping, redaction, or FXML bug should receive a regression test. In particular:

- use separate schemes/ports/sites/scans for ownership bugs;
- include fragments and changing query values for endpoint bugs;
- assert both positive detection and false-positive controls for regex changes;
- assert raw dummy secrets are absent from `toString`, evidence, history JSON, and exported reports;
- load the actual FXML route when fixing navigation or injection.

Never place working credentials or unauthorized target URLs in tests. Prefer synthetic `HttpResponseData` and `ScanEngine.demoScans` so the suite remains deterministic and offline.

## JavaDoc and package verification

After source documentation changes, also run:

```bash
mvn javadoc:javadoc
mvn clean package
```

Do not commit `target/site/apidocs`.
