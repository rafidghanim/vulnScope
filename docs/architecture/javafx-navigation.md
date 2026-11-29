# JavaFX Startup and Navigation

## Startup

`Main.main` launches JavaFX. `Main.start` creates `ServiceRegistry`, constructs `MainController`, loads `/fxml/main.fxml`, applies `/css/application.css`, and displays the primary stage.

FXML files intentionally do not declare `fx:controller`. Controllers need constructor dependencies, so every loader calls `FXMLLoader.setController` before `load`.

```mermaid
flowchart TD
    Launch[Main.main] --> Start[Main.start]
    Start --> Services[new ServiceRegistry]
    Start --> Shell[load main.fxml with MainController]
    Shell --> Dashboard[initialize → showDashboard]
    Nav[Sidebar action] --> Route[MainController route method]
    Route --> Controller[new page controller]
    Controller --> Load[load page FXML]
    Load --> Replace[contentPane children replaced]
    Replace --> Active[heading and nav style updated]
```

## Routes

`MainController` registers routes through the `onAction` handlers in `main.fxml`:

| Sidebar item | FXML | Controller |
|---|---|---|
| Dashboard | `dashboard.fxml` | `DashboardController` |
| New Scan | `scan.fxml` | `ScanController` |
| Endpoints | `endpoints.fxml` | `EndpointController` |
| Technologies | `technology.fxml` | `TechnologyController` |
| Recon | `recon.fxml` | `ReconController` |
| Findings | `findings.fxml` | `FindingsController` |
| CVE Matches | `findings.fxml` | `FindingsController(cveOnly=true)` |
| Scan History | `history.fxml` | `HistoryController` |
| Reports | `scan.fxml` | `ScanController` with selected/latest result |
| Settings | `settings.fxml` | `SettingsController` |

`info.fxml` and `InfoController` exist as a reusable static-content page but are not registered in the current sidebar.

## Page lifecycle and state

Navigation constructs a new page controller and page graph. `MainController.load` replaces all children in `contentPane`, updates the title, and applies `nav-button-active`. History is reloaded when page controllers are constructed. Long-lived shared state is limited to services and one non-static `ScanSelectionContext`.

The selection context exposes JavaFX properties for selected scan ID, origin, and endpoint. Changing scans clears a stale endpoint. Endpoint → Findings/Recon, Finding/Recon → Endpoint, and History → Result flows update this shared object before page switching.

Tables use controller-owned `ObservableList` instances. Site/scan lists are projections of persisted `ScanResult` objects; selecting one immediately replaces table content with data from that scan only.

## Background scanning

`ScanController` creates a daemon thread around `Task<ScanResult>`. `ScanEngine` runs in `Task.call`; `ScanObserver` callbacks use `updateProgress` and `updateMessage`, which safely marshal observable updates for JavaFX. Success/failure/cancel callbacks update controls on the JavaFX thread. The scan and demo buttons are disabled during work, and cancellation uses both `Task.cancel(true)` and the engine’s cancellation supplier.

## FXML type safety

Properties such as `TableView.placeholder` expect a `Node`, not a string. Always use nested object syntax:

```xml
<TableView>
    <placeholder>
        <Label text="Nothing here." styleClass="muted-small"/>
    </placeholder>
</TableView>
```

`ResourceIntegrityTest` prevents regression to `placeholder="..."`, and `NavigationFxmlSmokeTest` loads every route with real controllers.

See [adding a JavaFX page](../development/adding-javafx-page.md) and [debugging](../development/debugging.md).
