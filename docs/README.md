# VulnScope Developer Documentation

This documentation describes the code in the current repository. Begin with the architecture overview, then follow the guide for the subsystem you intend to change.

## Architecture

- [Architecture overview](architecture/overview.md)
- [Scan pipeline](architecture/scan-pipeline.md)
- [Data model and ownership](architecture/data-model.md)
- [Endpoint architecture](architecture/endpoint-architecture.md)
- [Scanner module system](architecture/module-system.md)
- [Persistence](architecture/persistence.md)
- [Reporting](architecture/reporting.md)
- [JavaFX startup and navigation](architecture/javafx-navigation.md)
- [Class reference](architecture/class-reference.md)
- [OOP patterns and SOLID boundaries](architecture/oop-design.md)

## Development

- [Getting started](development/getting-started.md)
- [Project structure](development/project-structure.md)
- [Adding a scanner module](development/adding-scanner-module.md)
- [Adding a vulnerability definition](development/adding-vulnerability-definition.md)
- [Adding a technology fingerprint](development/adding-technology-fingerprint.md)
- [Adding a secret pattern](development/adding-secret-pattern.md)
- [Adding a JavaFX page](development/adding-javafx-page.md)
- [Adding an analysis engine](development/adding-analysis-engine.md)
- [Adding a report format](development/adding-report-format.md)
- [Testing](development/testing.md)
- [Debugging](development/debugging.md)

## Security and reference

- [Scanner safety](security/scanner-safety.md)
- [Secret handling](security/secret-handling.md)
- [Vulnerability schema](reference/vulnerability-schema.md)
- [Fingerprint schema](reference/fingerprint-schema.md)
- [Secret pattern schema](reference/secret-pattern-schema.md)
- [Runtime configuration](reference/configuration.md)

## Maintenance

- [Architectural decisions](decisions/README.md)
- [Technical debt](technical-debt.md)
- [Known limitations](limitations.md)
- [Roadmap](roadmap.md)

The authoritative machine-readable resources are under `src/main/resources`. If documentation and executable validation differ, tests and current Java behavior take precedence; update both in the same change.
