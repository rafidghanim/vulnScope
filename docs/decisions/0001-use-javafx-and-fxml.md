# 0001: Use JavaFX and FXML

Status: Accepted

## Context

VulnScope is a Java desktop OOP project requiring a responsive multi-page interface without a web runtime.

## Decision

Use JavaFX controls, FXML page structure, and one shared CSS theme. Construct controllers in Java and inject them with `FXMLLoader.setController` so service dependencies can be passed through constructors. Run scans in JavaFX `Task` instances.

## Consequences

The application remains desktop-native and presentation structure is separated from controllers. FXML/controller mismatches are runtime-sensitive, so resource/navigation smoke tests are required. A graphical display is needed for full runtime verification.
