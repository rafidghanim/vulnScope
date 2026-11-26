// TODO(rafid): handle non-blocking credential prompt cancellation
package com.vulnscope.controller;

import com.vulnscope.auth.AuthConfig;
import com.vulnscope.auth.CredentialProvider;
import com.vulnscope.auth.FormAuthenticator;
import com.vulnscope.exception.InvalidTargetException;
import com.vulnscope.exception.ReportExportException;
import com.vulnscope.model.AuthMethod;
import com.vulnscope.model.AuthState;
import com.vulnscope.model.AuthSummary;
import com.vulnscope.model.Evidence;
import com.vulnscope.model.Finding;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.ScanResult;
import com.vulnscope.model.ScanSettingsState;
import com.vulnscope.model.Technology;
import com.vulnscope.service.HistoryService;
import com.vulnscope.service.ReportService;
import com.vulnscope.service.ScanEngine;
import com.vulnscope.service.ScanObserver;
import com.vulnscope.util.TimeUtil;
import com.vulnscope.util.UrlValidator;
import java.io.File;
import java.io.IOException;
import java.net.URI;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.concurrent.Task;
import javafx.fxml.FXML;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.layout.GridPane;
import javafx.stage.FileChooser;

/**
 * Adapts the scan service to JavaFX controls and owns the background {@link javafx.concurrent.Task}.
 *
 * <p>The controller validates presentation input, binds progress, handles cancellation, persists
 * completed results, and launches report export dialogs. HTTP, crawl, matching, and secret logic
 * remain in the service/scanner layers.</p>
 */
public class ScanController {
    private static final Logger LOGGER = Logger.getLogger(ScanController.class.getName());
    private final AtomicBoolean operationActive = new AtomicBoolean(false);
    @FXML private TextField targetField;
    @FXML private CheckBox safePostCheckBox;
    @FXML private TextField maxPagesField;
    @FXML private TextField maxDepthField;
    @FXML private TextField maxRequestsField;
    @FXML private TextField delayMillisField;
    @FXML private CheckBox sameOriginCheckBox;
    @FXML private CheckBox authEnabledCheckBox;
    @FXML private CheckBox authAutoDiscoverCheckBox;
    @FXML private CheckBox authAutoRegisterCheckBox;
    @FXML private TextField authLoginUrlField;
    @FXML private TextField authUsernameField;
    @FXML private PasswordField authPasswordField;
    @FXML private TextField authUserFieldOverride;
    @FXML private TextField authPassFieldOverride;
    @FXML private TextField authProtectedProbeField;
    @FXML private TextField authSuccessIndicatorField;
    @FXML private Button testAuthButton;
    @FXML private Label authStateLabel;
    @FXML private Label authDetailLabel;
    @FXML private Button scanButton;
    @FXML private Button cancelButton;
    @FXML private Button exportButton;
    @FXML private ProgressIndicator progressIndicator;
    @FXML private ProgressBar scanProgressBar;
    @FXML private Label scanStatusLabel;
    @FXML private Label currentStageLabel;
    @FXML private Label warningsBannerLabel;
    @FXML private Label requestCountLabel;
    @FXML private Label pagesCrawledLabel;
    @FXML private Label httpStatusLabel;
    @FXML private Label durationLabel;
    @FXML private Label timestampLabel;
    @FXML private TableView<Technology> technologyTable;
    @FXML private TableColumn<Technology, String> technologyNameColumn;
    @FXML private TableColumn<Technology, String> technologyVersionColumn;
    @FXML private TableColumn<Technology, String> technologyTypeColumn;
    @FXML private TableColumn<Technology, String> confidenceColumn;
    @FXML private TableColumn<Technology, String> evidenceColumn;
    @FXML private TableView<Finding> vulnerabilityTable;
    @FXML private TableColumn<Finding, String> cveColumn;
    @FXML private TableColumn<Finding, String> productColumn;
    @FXML private TableColumn<Finding, String> versionColumn;
    @FXML private TableColumn<Finding, String> cvssColumn;
    @FXML private TableColumn<Finding, String> severityColumn;
    @FXML private TableColumn<Finding, String> findingStatusColumn;
    @FXML private Label detailCveLabel;
    @FXML private Label detailSeverityLabel;
    @FXML private Label detailCvssLabel;
    @FXML private Label detailAffectedLabel;
    @FXML private Label detailDescriptionLabel;
    @FXML private Label detailEvidenceLabel;
    @FXML private Label detailRecommendationLabel;
    private final ScanEngine scanEngine;
    private final HistoryService historyService;
    private final ReportService reportService;
    private final Runnable historyAction;
    private final Consumer<ScanResult> selectionAction;
    private final ToastNotifier toastNotifier;
    private final Runnable onHistoryChanged;
    private final ScanSettingsState settingsState;
    private ScanResult currentResult;
    private Task<ScanResult> activeTask;

    /** Injects scan, persistence, reporting, and navigation collaborators for this page instance. */
    public ScanController(ScanEngine scanEngine, HistoryService historyService, ReportService reportService,
                          Runnable historyAction, Consumer<ScanResult> selectionAction) {
        this(scanEngine, historyService, reportService, historyAction, selectionAction, null, null, null);
    }

    public ScanController(ScanEngine scanEngine, HistoryService historyService, ReportService reportService,
                          Runnable historyAction, Consumer<ScanResult> selectionAction, ToastNotifier toastNotifier) {
        this(scanEngine, historyService, reportService, historyAction, selectionAction, toastNotifier, null, null);
    }

    public ScanController(ScanEngine scanEngine, HistoryService historyService, ReportService reportService,
                          Runnable historyAction, Consumer<ScanResult> selectionAction, ToastNotifier toastNotifier,
                          Runnable onHistoryChanged) {
        this(scanEngine, historyService, reportService, historyAction, selectionAction, toastNotifier, onHistoryChanged, null);
    }

    public ScanController(ScanEngine scanEngine, HistoryService historyService, ReportService reportService,
                          Runnable historyAction, Consumer<ScanResult> selectionAction, ToastNotifier toastNotifier,
                          Runnable onHistoryChanged, ScanSettingsState settingsState) {
        this.scanEngine = scanEngine;
        this.historyService = historyService;
        this.reportService = reportService;
        this.historyAction = historyAction;
        this.selectionAction = selectionAction;
        this.toastNotifier = toastNotifier;
        this.onHistoryChanged = onHistoryChanged;
        this.settingsState = settingsState;
    }

    @FXML
    private void initialize() {
        technologyNameColumn.setCellValueFactory(d -> text(d.getValue().getName()));
        technologyVersionColumn.setCellValueFactory(d -> text(valueOrUnknown(d.getValue().getVersion())));
        technologyTypeColumn.setCellValueFactory(d -> text(d.getValue().getType().toString().replace('_', ' ')));
        confidenceColumn.setCellValueFactory(d -> text(String.format("%.0f%%", d.getValue().getConfidence())));
        evidenceColumn.setCellValueFactory(d -> text(String.join(" • ", d.getValue().getEvidence())));
        cveColumn.setCellValueFactory(d -> text(d.getValue().getDefinitionId()));
        productColumn.setCellValueFactory(d -> text(d.getValue().getTitle()));
        versionColumn.setCellValueFactory(d -> text(valueOrUnknown(d.getValue().getTechnology())));
        cvssColumn.setCellValueFactory(d -> text(String.format("%.1f", d.getValue().getCvss())));
        severityColumn.setCellValueFactory(d -> text(d.getValue().getSeverity().toString()));
        severityColumn.setCellFactory(column -> severityCell());
        findingStatusColumn.setCellValueFactory(d -> text(d.getValue().getStatus().toString().replace('_', ' ')));
        vulnerabilityTable.getSelectionModel().selectedItemProperty().addListener((observable, previous, selected) -> showDetails(selected));
        if (authAutoDiscoverCheckBox != null && authUserFieldOverride != null && authPassFieldOverride != null) {
            authUserFieldOverride.disableProperty().bind(authAutoDiscoverCheckBox.selectedProperty());
            authPassFieldOverride.disableProperty().bind(authAutoDiscoverCheckBox.selectedProperty());
        }
        clearDetails();
    }

    @FXML
    private void startScan() {
        try { UrlValidator.validate(targetField.getText()); }
        catch (InvalidTargetException ex) { showAlert(Alert.AlertType.WARNING, "Invalid target", ex.getMessage()); return; }
        if (!tryAcquireOperation()) return;
        if (settingsState != null) settingsState.setLastTargetUrl(targetField.getText().trim());
        ScanPolicy policy = buildPolicy();
        AuthConfig authConfig = buildScanAuthConfig();
        if (authPasswordField != null) authPasswordField.clear();
        if (authConfig != null && authConfig.isEnabled() && authStateLabel != null) {
            authStateLabel.setText(AuthState.DISCOVERING_FORM.toString());
            if (authDetailLabel != null) authDetailLabel.setText("Two-phase scan scheduled: anonymous pass followed by HTML form authentication.");
        } else if (authConfig != null && authConfig.isAutoDiscoveryEnabled() && authStateLabel != null) {
            authStateLabel.setText(AuthState.DISCOVERING_FORM.toString());
            if (authDetailLabel != null) authDetailLabel.setText("Automatic authentication discovery enabled for root-URL scan.");
        } else if (authStateLabel != null) {
            authStateLabel.setText(AuthState.NOT_CONFIGURED.toString());
        }
        runAsync((observer, cancelled) -> scanEngine.scan(
                targetField.getText().trim(),
                policy,
                authConfig,
                req -> requestCredentialsOnFxThread(req, cancelled),
                observer,
                cancelled));
    }

    @FXML
    private void testAuthentication() {
        try {
            UrlValidator.validate(targetField.getText());
            if (authLoginUrlField == null || authLoginUrlField.getText() == null || authLoginUrlField.getText().isBlank()) {
                showAlert(Alert.AlertType.WARNING, "Login URL required", "Enter a Login URL before testing authentication.");
                return;
            }
            UrlValidator.validate(authLoginUrlField.getText());
        } catch (InvalidTargetException ex) {
            showAlert(Alert.AlertType.WARNING, "Invalid URL", ex.getMessage());
            return;
        }
        if (!tryAcquireOperation()) return;
        ScanPolicy policy = buildPolicy();
        AuthConfig effectiveAuth = buildAuthTestConfig();
        URI protectedProbe = parseOptionalUri(effectiveAuth.getProtectedProbeUrl());
        if (authPasswordField != null) authPasswordField.clear();
        setAuthTestRunning(true);
        if (authStateLabel != null) authStateLabel.setText(AuthState.AUTHENTICATING.toString());
        if (authDetailLabel != null) authDetailLabel.setText("Discovering login form and validating session...");

        final String targetUrl = targetField.getText().trim();
        UiTaskRunner.run("vulnscope-auth-test", () -> {
            try {
                var result = scanEngine.testAuthentication(targetUrl, policy, effectiveAuth, protectedProbe);
                if (result.session() != null) result.session().clear();
                return result;
            } finally {
                effectiveAuth.clearSecrets();
            }
        }, result -> {
            setAuthTestRunning(false);
            releaseOperation();
            if (authStateLabel != null) authStateLabel.setText(result.state().toString());
            if (authDetailLabel != null) {
                String msg = result.state() == AuthState.MFA_REQUIRED
                        ? "MFA_REQUIRED: " + (result.mfaReason() != null ? result.mfaReason() : result.summary()) + " Manual user intervention is required."
                        : result.summary();
                authDetailLabel.setText(msg);
            }
            if (result.state() == AuthState.MFA_REQUIRED) {
                showAlert(Alert.AlertType.INFORMATION, "MFA Required",
                        "Authentication stopped because an MFA/OTP challenge was detected. VulnScope never bypasses or guesses OTP codes.");
            }
        }, ex -> {
            setAuthTestRunning(false);
            releaseOperation();
            effectiveAuth.clearSecrets();
            if (authStateLabel != null) authStateLabel.setText(AuthState.AUTH_FAILED.toString());
            if (authDetailLabel != null) authDetailLabel.setText(ex == null ? "Authentication test failed." : ex.getMessage());
        });
    }

    AuthConfig buildScanAuthConfig() {
        if (settingsState != null) {
            return settingsState.toScanAuthConfig();
        }
        boolean explicitAuth = authEnabledCheckBox != null && authEnabledCheckBox.isSelected();
        boolean autoDiscover = authAutoDiscoverCheckBox != null && authAutoDiscoverCheckBox.isSelected();
        if (!explicitAuth && !autoDiscover) return null;
        AuthConfig cfg = buildAuthConfigFromFields();
        cfg.setAutoDiscoveryEnabled(autoDiscover);
        cfg.setAutoRegisterEnabled(authAutoRegisterCheckBox != null && authAutoRegisterCheckBox.isSelected());
        cfg.setEnabled(explicitAuth || cfg.hasCredentials());
        return cfg;
    }

    AuthConfig buildAuthTestConfig() {
        return buildAuthConfigFromFields();
    }

    private AuthConfig buildAuthConfigFromFields() {
        AuthConfig cfg = new AuthConfig();
        cfg.setEnabled(true);
        cfg.setMethod(AuthMethod.HTML_FORM);
        cfg.setLoginUrl(authLoginUrlField == null || authLoginUrlField.getText() == null ? null : authLoginUrlField.getText().trim());
        cfg.setUsername(authUsernameField == null ? null : authUsernameField.getText());
        cfg.setPassword(authPasswordField == null || authPasswordField.getText() == null ? "" : authPasswordField.getText());
        boolean autoDiscover = authAutoDiscoverCheckBox == null || authAutoDiscoverCheckBox.isSelected();
        if (!autoDiscover) {
            cfg.setUsernameFieldOverride(authUserFieldOverride == null ? null : authUserFieldOverride.getText());
            cfg.setPasswordFieldOverride(authPassFieldOverride == null ? null : authPassFieldOverride.getText());
        }
        cfg.setProtectedProbeUrl(authProtectedProbeField == null || authProtectedProbeField.getText() == null
                ? null : authProtectedProbeField.getText().trim());
        cfg.setSuccessIndicator(authSuccessIndicatorField == null ? null : authSuccessIndicatorField.getText());
        return cfg;
    }

    boolean tryAcquireOperation() {
        return operationActive.compareAndSet(false, true);
    }

    void releaseOperation() {
        operationActive.set(false);
    }

    boolean isOperationActive() {
        return operationActive.get();
    }

    private void setAuthTestRunning(boolean running) {
        if (testAuthButton != null) testAuthButton.setDisable(running);
        if (scanButton != null) scanButton.setDisable(running);
        if (targetField != null) targetField.setDisable(running);
    }

    private static URI parseOptionalUri(String raw) {
        if (raw == null || raw.isBlank()) return null;
        try { return URI.create(raw.trim()); }
        catch (IllegalArgumentException ex) { return null; }
    }

    private ScanPolicy buildPolicy() {
        boolean safePost = safePostCheckBox != null && safePostCheckBox.isSelected();
        if (settingsState != null) {
            return settingsState.toScanPolicy(safePost);
        }
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setSafePostVerification(safePost);
        policy.setMaxPages(parseBoundedInt(maxPagesField, policy.getMaxPages()));
        policy.setMaxDepth(parseBoundedInt(maxDepthField, policy.getMaxDepth()));
        policy.setMaxRequests(parseBoundedInt(maxRequestsField, policy.getMaxRequests()));
        policy.setRequestDelayMillis(parseBoundedInt(delayMillisField, (int) policy.getRequestDelayMillis()));
        if (sameOriginCheckBox != null) policy.setSameOriginOnly(sameOriginCheckBox.isSelected());
        return policy;
    }

    private int parseBoundedInt(TextField field, int fallback) {
        if (field == null || field.getText() == null || field.getText().isBlank()) return fallback;
        try { return Integer.parseInt(field.getText().trim()); }
        catch (NumberFormatException ex) { return fallback; }
    }

    @FXML private void cancelScan() {
        if (activeTask != null) activeTask.cancel(true);
    }

    private void runAsync(ScanOperation operation) {
        setRunning(true);
        Task<ScanResult> task = new Task<>() {
            @Override protected ScanResult call() throws Exception {
                ScanObserver observer = (phase, progress, requests, pages) -> {
                    updateProgress(progress, 1.0);
                    updateMessage(phase.getDisplayName() + "|" + requests + "|" + pages);
                };
                return operation.run(observer, this::isCancelled);
            }
        };
        activeTask = task;
        scanProgressBar.progressProperty().bind(task.progressProperty());
        task.messageProperty().addListener((observable, oldValue, value) -> updateProgressLabels(value));
        task.setOnSucceeded(event -> complete(task.getValue()));
        task.setOnCancelled(event -> {
            setRunning(false);
            scanStatusLabel.setText("Scan Cancelled");
            currentStageLabel.setText("Cancelled safely");
        });
        task.setOnFailed(event -> fail(task.getException()));
        Thread thread = new Thread(task, "vulnscope-scan-worker");
        thread.setDaemon(true);
        thread.start();
    }

    private void complete(ScanResult result) {
        displayResult(result);
        setRunning(false);
        UiTaskRunner.run("vulnscope-history-save", () -> {
            historyService.save(result);
            return null;
        }, ignored -> {
            if (onHistoryChanged != null) onHistoryChanged.run();
        }, ex -> {
            LOGGER.log(Level.WARNING, "Scan completed but history could not be saved", ex);
            showAlert(Alert.AlertType.WARNING, "History not saved", "The scan completed, but its history could not be saved.");
        });
    }

    private void fail(Throwable error) {
        LOGGER.log(Level.WARNING, "Scan failed", error);
        setRunning(false);
        scanStatusLabel.setText("Scan Failed");
        scanStatusLabel.getStyleClass().add("status-error");
        showAlert(Alert.AlertType.ERROR, "Scan failed", error == null ? "The scan could not be completed." : error.getMessage());
    }

    public void displayResult(ScanResult result) {
        currentResult = result;
        if (selectionAction != null) selectionAction.accept(result);
        targetField.setText(result.getTarget().getUrl());
        scanStatusLabel.getStyleClass().removeAll("status-error", "status-cancelled");
        List<String> warnings = result.getWarnings();
        if (result.getStatus() == com.vulnscope.model.ScanStatus.COMPLETE_WITH_WARNINGS || !warnings.isEmpty()) {
            scanStatusLabel.setText("Complete with Warnings");
            scanStatusLabel.getStyleClass().add("status-cancelled");
            currentStageLabel.setText(warnings.size() + " module warning(s)");
            warningsBannerLabel.setText("Module warnings: " + String.join(" | ", warnings));
            warningsBannerLabel.setVisible(true);
            warningsBannerLabel.setManaged(true);
        } else {
            scanStatusLabel.setText("Scan Complete");
            currentStageLabel.setText("Complete");
            warningsBannerLabel.setVisible(false);
            warningsBannerLabel.setManaged(false);
        }
        requestCountLabel.setText(String.valueOf(result.getRequestCount()));
        pagesCrawledLabel.setText(String.valueOf(result.getPagesCrawled()));
        httpStatusLabel.setText(result.getHttpStatus() == 0 ? "HTTP —" : "HTTP " + result.getHttpStatus());
        durationLabel.setText(TimeUtil.duration(result.getScanDurationMillis()));
        timestampLabel.setText(TimeUtil.format(result.getTimestamp()));
        updateAuthSummaryLabels(result.getAuthSummary());
        technologyTable.setItems(FXCollections.observableArrayList(result.getTechnologies()));
        vulnerabilityTable.setItems(FXCollections.observableArrayList(result.getFindings()));
        exportButton.setDisable(false);
        if (!result.getFindings().isEmpty()) vulnerabilityTable.getSelectionModel().selectFirst(); else clearDetails();
    }

    @FXML
    private void exportReport() {
        if (currentResult == null) return;
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Export VulnScope Report");
        chooser.setInitialFileName("vulnscope-report-" + currentResult.getId().substring(0, 8) + ".pdf");
        chooser.getExtensionFilters().addAll(
                new FileChooser.ExtensionFilter("PDF report (*.pdf)", "*.pdf"),
                new FileChooser.ExtensionFilter("Markdown report (*.md)", "*.md"),
                new FileChooser.ExtensionFilter("Text report (*.txt)", "*.txt"),
                new FileChooser.ExtensionFilter("JSON report (*.json)", "*.json"));
        File file = chooser.showSaveDialog(exportButton.getScene().getWindow());
        if (file == null) return;
        String expectedExtension = chooser.getSelectedExtensionFilter().getExtensions().getFirst().substring(1);
        final File targetFile = !file.getName().toLowerCase().endsWith(expectedExtension)
                ? new File(file.getParentFile(), file.getName() + expectedExtension)
                : file;
        final ScanResult snapshot = currentResult;
        exportButton.setDisable(true);
        UiTaskRunner.run("vulnscope-report-export", () -> {
            reportService.export(snapshot, targetFile.toPath());
            return targetFile.getName();
        }, fileName -> {
            exportButton.setDisable(false);
            if (toastNotifier != null) {
                toastNotifier.showSuccess("Report exported successfully", fileName);
            } else {
                showAlert(Alert.AlertType.INFORMATION, "Report exported", "Report exported successfully: " + fileName);
            }
        }, ex -> {
            exportButton.setDisable(false);
            LOGGER.log(Level.WARNING, "Report export failed", ex);
            String msg = ex == null ? "Unknown export error." : ex.getMessage();
            if (toastNotifier != null) {
                toastNotifier.showError("Report export failed", msg);
            } else {
                showAlert(Alert.AlertType.ERROR, "Export failed", msg);
            }
        });
    }

    @FXML private void openHistory() { historyAction.run(); }

    private void setRunning(boolean running) {
        if (!running) {
            releaseOperation();
            if (scanProgressBar.progressProperty().isBound()) scanProgressBar.progressProperty().unbind();
        }
        activeTask = running ? activeTask : null;
        scanButton.setDisable(running); targetField.setDisable(running);
        if (testAuthButton != null) testAuthButton.setDisable(running);
        cancelButton.setDisable(!running); progressIndicator.setVisible(running); progressIndicator.setManaged(running);
        scanProgressBar.setVisible(running); scanProgressBar.setManaged(running);
        if (running) {
            scanStatusLabel.getStyleClass().remove("status-error");
            scanStatusLabel.setText("Scanning..."); currentStageLabel.setText("Starting");
            requestCountLabel.setText("0"); pagesCrawledLabel.setText("0");
            httpStatusLabel.setText("HTTP —"); durationLabel.setText("Running"); timestampLabel.setText("—");
        }
    }

    private void updateProgressLabels(String value) {
        if (value == null || value.isBlank()) return;
        String[] parts = value.split("\\|", -1);
        currentStageLabel.setText(parts[0]);
        if (parts.length > 1) requestCountLabel.setText(parts[1]);
        if (parts.length > 2) pagesCrawledLabel.setText(parts[2]);
    }

    private void showDetails(Finding finding) {
        if (finding == null) { clearDetails(); return; }
        detailCveLabel.setText(finding.getDefinitionId() + " — " + finding.getTitle());
        detailSeverityLabel.setText(finding.getSeverity().toString());
        detailCvssLabel.setText(String.format("%.1f • %.0f%% confidence", finding.getCvss(), finding.getConfidence())
                + (finding.getVerificationStatus() == null ? "" : " • " + finding.getVerificationStatus()));
        detailAffectedLabel.setText("[" + finding.getAccessContext() + "] "
                + (finding.getHttpMethod() == null ? "" : finding.getHttpMethod() + " ")
                + valueOrUnknown(finding.getEndpoint()) + (finding.getParameter() == null ? "" : " • parameter: " + finding.getParameter()));
        String verif = finding.formatVerificationDetails();
        detailDescriptionLabel.setText(verif.isEmpty() ? finding.getDescription() : finding.getDescription() + "\n\n" + verif);
        detailEvidenceLabel.setText(String.join("\n", finding.getEvidence().stream().map(this::formatEvidence).toList()));
        detailRecommendationLabel.setText(finding.getRecommendation());
    }

    private String formatEvidence(Evidence evidence) {
        return "• " + evidence.getType() + " — " + evidence.getValue() + " (" + evidence.getExplanation() + ")";
    }

    private void clearDetails() {
        detailCveLabel.setText("Select a finding"); detailSeverityLabel.setText("—"); detailCvssLabel.setText("—");
        detailAffectedLabel.setText("—"); detailDescriptionLabel.setText("—");
        detailEvidenceLabel.setText("—"); detailRecommendationLabel.setText("—");
    }

    private TableCell<Finding, String> severityCell() {
        return new TableCell<>() {
            @Override protected void updateItem(String severity, boolean empty) {
                super.updateItem(severity, empty); setText(empty ? null : severity);
                getStyleClass().removeAll("severity-info", "severity-low", "severity-medium", "severity-high", "severity-critical");
                if (!empty && severity != null) getStyleClass().add("severity-" + severity.toLowerCase());
            }
        };
    }

    private void updateAuthSummaryLabels(AuthSummary summary) {
        if (authStateLabel == null || authDetailLabel == null) return;
        if (summary == null) {
            authStateLabel.setText(AuthState.NOT_CONFIGURED.toString());
            authDetailLabel.setText("Guest scan completed.");
            return;
        }
        authStateLabel.setText(summary.getFinalState().toString());
        String mfaNote = summary.isMfaDetected()
                ? " | MFA_REQUIRED (" + (summary.getMfaReason() == null ? "manual intervention required" : summary.getMfaReason()) + ")"
                : "";
        String interventionNote = summary.getInterventionReason() != null && !summary.getInterventionReason().isBlank()
                ? " | Intervention: " + summary.getInterventionReason() : "";
        String discoveredNote = summary.getDiscoveredLoginUrl() != null && !summary.getDiscoveredLoginUrl().isBlank()
                ? " | Login: " + summary.getDiscoveredLoginUrl() : "";
        String expNote = summary.getSessionExpirationEvents() > 0
                ? " | Session expirations: " + summary.getSessionExpirationEvents() : "";
        authDetailLabel.setText(String.format(
                "Method: %s | Routes (Anon/Auth/AuthOnly): %d/%d/%d | Findings (Anon/Auth): %d/%d | Requests (Anon/Auth/AuthScan/Verify): %d/%d/%d/%d%s%s%s%s",
                summary.getMethod(), summary.getAnonymousRouteCount(), summary.getAuthenticatedRouteCount(),
                summary.getAuthenticatedOnlyRouteCount(), summary.getAnonymousFindingCount(), summary.getAuthenticatedFindingCount(),
                summary.getAnonymousRequestsUsed(), summary.getAuthRequestsUsed(), summary.getAuthenticatedScanRequestsUsed(),
                summary.getVerificationRequestsUsed(), discoveredNote, mfaNote, interventionNote, expNote));
    }

    private CredentialProvider.CredentialPromptResult requestCredentialsOnFxThread(
            CredentialProvider.CredentialPromptRequest request, BooleanSupplier cancelled) {
        if (cancelled != null && cancelled.getAsBoolean()) {
            return CredentialProvider.CredentialPromptResult.skipped();
        }
        CompletableFuture<CredentialProvider.CredentialPromptResult> future = new CompletableFuture<>();
        final Dialog<?>[] dialogRef = new Dialog<?>[1];
        Runnable showPrompt = () -> {
            if (authStateLabel != null) authStateLabel.setText(AuthState.CREDENTIALS_REQUIRED.toString());
            if (authDetailLabel != null) {
                authDetailLabel.setText("Discovered login form at " + request.discoveredLoginUrl() + ". Credentials required to continue authenticated scanning.");
            }
            Dialog<CredentialProvider.CredentialPromptResult> dialog = new Dialog<>();
            dialogRef[0] = dialog;
            dialog.setTitle("Credentials Required");
            dialog.setHeaderText("Login form found at " + request.discoveredLoginUrl());
            ButtonType signInBtn = new ButtonType("Sign In", ButtonBar.ButtonData.OK_DONE);
            ButtonType skipBtn = new ButtonType("Skip", ButtonBar.ButtonData.CANCEL_CLOSE);
            dialog.getDialogPane().getButtonTypes().addAll(signInBtn, skipBtn);

            GridPane grid = new GridPane();
            grid.setHgap(10);
            grid.setVgap(8);
            TextField userField = new TextField();
            userField.setPromptText("Username / Email");
            PasswordField passField = new PasswordField();
            passField.setPromptText("Password (in-memory only)");
            grid.add(new Label("Username:"), 0, 0);
            grid.add(userField, 1, 0);
            grid.add(new Label("Password:"), 0, 1);
            grid.add(passField, 1, 1);
            dialog.getDialogPane().setContent(grid);

            dialog.setResultConverter(btn -> {
                if (btn == signInBtn && userField.getText() != null && !userField.getText().isBlank()) {
                    String u = userField.getText();
                    char[] p = passField.getText() == null ? new char[0] : passField.getText().toCharArray();
                    passField.clear();
                    return CredentialProvider.CredentialPromptResult.of(u, p);
                }
                passField.clear();
                return CredentialProvider.CredentialPromptResult.skipped();
            });
            future.complete(dialog.showAndWait().orElse(CredentialProvider.CredentialPromptResult.skipped()));
        };
        if (Platform.isFxApplicationThread()) {
            showPrompt.run();
        } else {
            Platform.runLater(showPrompt);
        }
        while (!future.isDone()) {
            if (cancelled != null && cancelled.getAsBoolean()) {
                future.cancel(true);
                Platform.runLater(() -> {
                    if (dialogRef[0] != null) dialogRef[0].close();
                });
                return CredentialProvider.CredentialPromptResult.skipped();
            }
            try {
                return future.get(250, TimeUnit.MILLISECONDS);
            } catch (TimeoutException ignored) {
                // Poll cancellation cleanly while waiting for FX dialog response.
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                return CredentialProvider.CredentialPromptResult.skipped();
            } catch (Exception ex) {
                return CredentialProvider.CredentialPromptResult.skipped();
            }
        }
        if (!future.isCancelled()) {
            try {
                return future.getNow(CredentialProvider.CredentialPromptResult.skipped());
            } catch (Exception ignored) {
                return CredentialProvider.CredentialPromptResult.skipped();
            }
        }
        return CredentialProvider.CredentialPromptResult.skipped();
    }

    private ReadOnlyStringWrapper text(String value) { return new ReadOnlyStringWrapper(value == null ? "" : value); }
    private String valueOrUnknown(String value) { return value == null || value.isBlank() ? "Unknown" : value; }
    private void showAlert(Alert.AlertType type, String title, String message) {
        Alert alert = new Alert(type); alert.setTitle("VulnScope"); alert.setHeaderText(title); alert.setContentText(message); alert.showAndWait();
    }

    @FunctionalInterface private interface ScanOperation {
        ScanResult run(ScanObserver observer, BooleanSupplier cancelled) throws Exception;
    }
}
