package com.vulnscope.controller;

import com.vulnscope.Main;
import com.vulnscope.model.ScanResult;
import com.vulnscope.service.ServiceRegistry;
import java.io.IOException;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;

/**
 * Owns the main window shell and constructs each navigable page controller.
 *
 * <p>FXML files intentionally omit {@code fx:controller}; this controller supplies page
 * controllers with {@link FXMLLoader#setController(Object)} so dependencies can be passed by
 * constructor. The class may coordinate navigation and shared selection, but it must not contain
 * scan or persistence algorithms.</p>
 */
public class MainController {
    private static final Logger LOGGER = Logger.getLogger(MainController.class.getName());
    @FXML private StackPane contentPane;
    @FXML private Label pageTitle;
    @FXML private VBox navigationBox;
    @FXML private VBox toastContainer;
    private final ServiceRegistry services;
    private final ScanSelectionContext selection = new ScanSelectionContext();
    private ToastNotifier toastNotifier;
    private volatile List<ScanResult> cachedHistory = List.of();

    /** Creates the navigation shell using dependencies from the application composition root. */
    public MainController(ServiceRegistry services) { this.services = services; }

    @FXML
    private void initialize() {
        toastNotifier = new ToastNotifier(toastContainer);
        showDashboard();
        refreshHistoryAsync(this::showDashboardIfActive);
    }

    @FXML private void showDashboard() {
        DashboardController controller = new DashboardController(services.getHistoryService(), cachedHistory, this::showNewScan, this::showHistoricalResult);
        load("dashboard.fxml", controller, "Dashboard", "Dashboard");
    }

    @FXML private void showNewScan() {
        loadScanPage("New Scan", "New Scan", null);
    }

    @FXML private void showTechnology() {
        load("technology.fxml", new TechnologyController(allResults(), selection), "Technology Detection", "Technologies");
    }

    @FXML private void showEndpoints() {
        load("endpoints.fxml", new EndpointController(allResults(), selection, this::showRelatedFindings, this::showRecon), "Endpoint Explorer", "Endpoints");
    }

    @FXML private void showRecon() {
        load("recon.fxml", new ReconController(allResults(), selection, this::showEndpoints), "Passive Secret Exposure Recon", "Recon");
    }

    @FXML private void showFindings() {
        selection.selectEndpoint(null);
        load("findings.fxml", new FindingsController(allResults(), selection, false, this::showEndpoints,
                services.getHistoryService(), () -> refreshHistoryAsync(null)), "Potential Findings", "Findings");
    }

    private void showRelatedFindings() {
        load("findings.fxml", new FindingsController(allResults(), selection, false, this::showEndpoints,
                services.getHistoryService(), () -> refreshHistoryAsync(null)), "Potential Findings", "Findings");
    }

    @FXML private void showCveMatches() {
        selection.selectEndpoint(null);
        load("findings.fxml", new FindingsController(allResults(), selection, true, this::showEndpoints,
                services.getHistoryService(), () -> refreshHistoryAsync(null)), "Potential CVE Matches", "CVE Matches");
    }

    @FXML private void showHistory() {
        HistoryController controller = new HistoryController(services.getHistoryService(), this::showHistoricalResult, () -> refreshHistoryAsync(null));
        load("history.fxml", controller, "Scan History", "Scan History");
    }

    @FXML private void showReports() {
        loadScanPage("Reports", "Reports", latestResult());
    }

    @FXML private void showSettings() {
        load("settings.fxml", new SettingsController(services.getVulnerabilityRepository(), services.getFingerprintRepository(),
                services.getSecretPatternRepository(), services.getThemeService(),
                services.getScanEngine(), services.getScanSettingsState()), "Settings", "Settings");
    }

    private void loadScanPage(String title, String active, ScanResult initial) {
        ScanController controller = new ScanController(services.getScanEngine(), services.getHistoryService(), services.getReportService(),
                this::showHistory, selection::selectScan, toastNotifier, () -> refreshHistoryAsync(null), services.getScanSettingsState());
        load("scan.fxml", controller, title, active);
        if (initial != null) controller.displayResult(initial);
    }

    private void showHistoricalResult(ScanResult result) { selection.selectScan(result); loadScanPage("Scan Result", "Scan History", result); }

    private ScanResult latestResult() {
        return new com.vulnscope.service.ScanQueryService().selected(allResults(), selection.getSelectedScanId());
    }

    private List<ScanResult> allResults() { return cachedHistory; }

    private void refreshHistoryAsync(Runnable onLoaded) {
        UiTaskRunner.run("vulnscope-history-load", () -> services.getHistoryService().load(), scans -> {
            cachedHistory = scans == null ? List.of() : List.copyOf(scans);
            if (onLoaded != null) onLoaded.run();
        }, ex -> LOGGER.log(Level.WARNING, "Unable to refresh scan history asynchronously", ex));
    }

    private void showDashboardIfActive() {
        if ("Dashboard".equals(pageTitle.getText())) showDashboard();
    }

    private void load(String resource, Object controller, String title, String active) {
        try {
            FXMLLoader loader = new FXMLLoader(Main.class.getResource("/fxml/" + resource));
            loader.setController(controller);
            Parent page = loader.load();
            contentPane.getChildren().setAll(page);
            pageTitle.setText(title);
            setActive(active);
        } catch (IOException | RuntimeException ex) {
            contentPane.getChildren().setAll(new Label("Unable to load this page."));
            LOGGER.log(Level.SEVERE, "Unable to load FXML page " + resource, ex);
        }
    }

    private void setActive(String text) {
        for (Node node : navigationBox.getChildren()) {
            node.getStyleClass().remove("nav-button-active");
            if (node instanceof Button button && button.getText().equals(text)) button.getStyleClass().add("nav-button-active");
        }
    }
}
