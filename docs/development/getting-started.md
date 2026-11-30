# Getting Started

## Requirements

- JDK 21 or newer (`maven.compiler.release` is 21)
- Maven 3.9 or a recent compatible Maven 3.x release
- A graphical desktop/display for interactive JavaFX startup
- Network access only when performing a live scan; the demo and test suite are offline

JavaFX native artifacts are resolved by Maven. No system JavaFX SDK path or module-path script is required for the documented commands.

## Verify the environment

```bash
java -version
mvn -version
```

Both commands should report Java 21 or newer.

## Build and run

```bash
mvn clean test
mvn clean package
mvn javafx:run
```

Generate source JavaDoc with:

```bash
mvn javadoc:javadoc
```

Generated artifacts go below `target/` and are not source-controlled.

## First development walkthrough

1. Run `mvn javafx:run`.
2. Open **New Scan** and select **Load Demo Scan**.
3. Visit Endpoints, Technologies, Recon, Findings, Scan History, Reports, and Settings.
4. Switch between `test.local` and `demo.local` to observe scan isolation.
5. Inspect `ServiceRegistry` for dependency wiring and `ScanEngine` for stage order.
6. Read the [scan pipeline](../architecture/scan-pipeline.md) before changing scanner behavior.

## Common setup problems

- **`release version 21 not supported`**: Maven is using an older JDK. Set `JAVA_HOME` to JDK 21+ and confirm `mvn -version`.
- **JavaFX display error**: `javafx:run` requires a working GUI display. The route smoke test is disabled by default; run it only with `-DrunFxSmoke=true` in a graphical environment.
- **Dependency resolution failure**: Maven needs its dependencies in the local repository or network access to Maven Central for the first build.
- **Missing FXML/data resource**: run `mvn clean package` so resources are recopied to `target/classes`.

History and imported definitions are user data below `~/.vulnscope`; deleting `target/` does not delete them.
