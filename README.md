# VulnScope

VulnScope is a Java 21 and JavaFX desktop tool for web vulnerability assessment. It runs bounded HTTP checks, discovers same-origin endpoints, fingerprints technologies, checks passive configuration issues, matches known CVEs, and flags potential secret exposures with values masked.

Automated findings are potential or informational observations only. A match does not prove exploitability, so you still need to verify results manually.

## Features

- JavaFX dashboard, scan, endpoint, technology, recon, findings/CVE, history, reports, and settings pages
- asynchronous scans with progress and cancellation
- GET/HEAD/OPTIONS-only HTTP engine with timeouts, redirect checks, TLS validation, and a 2 MB body limit
- crawler bounded to 30 pages, depth 2, 100 requests, a 100 ms delay, and same origin by default
- static links, forms, parameters, scripts, stylesheets, robots, sitemap, metadata, and linked source-map discovery
- JSON-driven vulnerability definitions, technology fingerprints, and precompiled secret patterns
- evidence, confidence, deduplication, risk ordering, and scan/site ownership
- JSON history with deletion and TXT/JSON report export
- offline two-site demo

## Architecture summary

```

See [project structure](docs/development/project-structure.md) for the file inventory.mermaid
flowchart LR
    UI[JavaFX/FXML] --> C[Controllers]
    C --> E[ScanEngine]
    E --> H[HTTP + crawler]
    E --> F[FingerprintEngine]
    E --> M[ScannerModuleRegistry]
    M --> D[DetectionEngine + repositories]
    E --> R[ScanResult]
    R --> P[History + reports + scoped GUI]
```

See [project structure](docs/development/project-structure.md) for the file inventory.

`ServiceRegistry` wires the application together. Controllers handle UI events, services manage scanning and persistence, scanners implement individual checks, repositories load JSON datasets, and models hold domain state. The active scan path runs through `FingerprintEngine`, `VulnerabilityDefinition`, `DetectionEngine`, and `Finding`.

See the [developer documentation index](docs/README.md) for the dependency map, scan pipeline, schemas, and extension guides.

## Project structure

```

See [project structure](docs/development/project-structure.md) for the file inventory.text
src/main/java/com/vulnscope/
├── controller/   JavaFX adapters and shared selection
├── exception/    user-oriented domain failures
├── model/        scan, endpoint, technology, evidence, finding, and dataset models
├── repository/   JSON dataset repositories and validators
├── scanner/      modules and matching strategies
├── service/      orchestration, HTTP, crawl, history, query, and reports
└── util/         normalization, versioning, redaction, and Gson adapters

src/main/resources/
├── css/
├── data/
├── fxml/
└── schema/
```

See [project structure](docs/development/project-structure.md) for the file inventory.

## How to run

Requirements: JDK 21+ and Maven.

```

See [project structure](docs/development/project-structure.md) for the file inventory.bash
mvn clean javafx:run
```

See [project structure](docs/development/project-structure.md) for the file inventory.

Verification:

```

See [project structure](docs/development/project-structure.md) for the file inventory.bash
mvn clean test
mvn clean package
mvn javadoc:javadoc
```

See [project structure](docs/development/project-structure.md) for the file inventory.

Dependencies are JavaFX Controls/FXML 21.0.4, Gson 2.11.0, jsoup 1.18.1, and JUnit Jupiter 5.11.0.

## How scanning works

The UI validates the target URL and runs `ScanEngine` inside a JavaFX `Task`. From there, the engine fetches the primary response, crawls in-scope endpoints, and fingerprints technologies. It then runs scanner modules by phase, matches JSON vulnerability definitions, deduplicates and ranks findings, and stores everything in a `ScanResult` for history, reports, and site-scoped views. See the [scan pipeline](docs/architecture/scan-pipeline.md) for details.

## Dataset extensibility

- Vulnerability definitions: `src/main/resources/data/vulnerabilities/**/*.json`
- Technology fingerprints: `src/main/resources/data/fingerprints.json`
- Secret patterns: `src/main/resources/data/patterns/secrets.json`
- Vulnerability schema: `src/main/resources/schema/vulnerability-schema.json`

Settings can reload all three repositories, and vulnerability definitions also support validated import into the per-user dataset. For format details, see the guides for [vulnerability definitions](docs/development/adding-vulnerability-definition.md), [fingerprints](docs/development/adding-technology-fingerprint.md), and [secret patterns](docs/development/adding-secret-pattern.md).

## Demo

Open New Scan -> Load Demo Scan. The offline demo generates separate results for `https://test.local` and `https://demo.local`, including scoped endpoints, technology versions, configuration findings, potential CVE matches, and masked fake secrets. You can switch between sites on the Endpoints and Recon pages to check isolation.

## Safety model

VulnScope does not execute JavaScript or exploits, submit forms, brute-force credentials/directories, bypass authentication/TLS, reuse discovered tokens, send destructive methods, extract data, or create shells/persistence. Secret values are masked and fingerprinted before entering GUI, history, findings, or reports. See [scanner safety](docs/security/scanner-safety.md) and [secret handling](docs/security/secret-handling.md).

Use VulnScope only on systems you own or are explicitly authorized to assess.

## Development and testing

Start with [getting started](docs/development/getting-started.md). Extension guides cover scanner modules, analysis engines, JavaFX pages, report formats, and datasets. See [testing](docs/development/testing.md) for test conventions and [debugging](docs/development/debugging.md) for common runtime failures.

## Known limitations

Fingerprints and regex rules are heuristic, so websites can hide or spoof versions and package backports may cause false version matches. The crawler also does not execute JavaScript or handle authentication, history migration is best effort, and the local dataset is static rather than a live advisory feed. See [limitations](docs/limitations.md) and [technical debt](docs/technical-debt.md).

## Disclaimer

VulnScope correlates observable responses, technology fingerprints, configuration indicators, and vulnerability definitions. Treat every finding as a lead that requires manual verification rather than proof of exploitability.
