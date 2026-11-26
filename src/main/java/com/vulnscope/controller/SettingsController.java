package com.vulnscope.controller;

import com.vulnscope.auth.AuthConfig;
import com.vulnscope.exception.InvalidTargetException;
import com.vulnscope.model.AuthState;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.ScanSettingsState;
import com.vulnscope.repository.DefinitionImportResult;
import com.vulnscope.repository.FingerprintRepository;
import com.vulnscope.repository.SecretPatternRepository;
import com.vulnscope.repository.VulnerabilityRepository;
import com.vulnscope.service.ScanEngine;
import com.vulnscope.service.ThemeService;
import com.vulnscope.util.OriginUtil;
import com.vulnscope.util.TimeUtil;
import com.vulnscope.util.UrlValidator;
import java.io.File;
import java.io.IOException;
import java.net.URI;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.logging.Level;
import java.util.logging.Logger;
import javafx.fxml.FXML;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ChoiceBox;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.stage.FileChooser;

/** Dataset manager, scan policy settings, and in-memory authentication configuration. */
public class SettingsController {
    private static final Logger LOGGER = Logger.getLogger(SettingsController.class.getName());
    private final AtomicBoolean authTestActive = new AtomicBoolean(false);
    @FXML private Label loadedLabel;
    @FXML private Label cveLabel;
    @FXML private Label genericLabel;
    @FXML private Label failedLabel;
    @FXML private Label fingerprintLabel;
    @FXML private Label secretPatternLabel;
    @FXML private Label datasetNameLabel;
    @FXML private Label versionLabel;
    @FXML private Label updatedLabel;
    @FXML private Label pathLabel;
    @FXML private Label lastLoadedLabel;
    @FXML private Button importButton;
    @FXML private ChoiceBox<ThemeService.Theme> themeChoiceBox;
    @FXML private TextField maxPagesField;
    @FXML private TextField maxDepthField;
    @FXML private TextField maxRequestsField;
    @FXML private TextField delayMillisField;
    @FXML private CheckBox sameOriginCheckBox;
    @FXML private CheckBox authAutoDiscoverCheckBox;
    @FXML private CheckBox authEnabledCheckBox;
    @FXML private CheckBox authAutoRegisterCheckBox;
    @FXML private TextField authUsernameField;
    @FXML private PasswordField authPasswordField;
    @FXML private TextField authTestTargetField;
    @FXML private TextField authLoginUrlField;
    @FXML private TextField authProtectedProbeField;
    @FXML private TextField authUserFieldOverride;
    @FXML private TextField authPassFieldOverride;
    @FXML private TextField authSuccessIndicatorField;
    @FXML private Button testAuthButton;
    @FXML private Label authStateLabel;
    @FXML private Label authDetailLabel;

    private final VulnerabilityRepository repository;
    private final FingerprintRepository fingerprintRepository;
    private final SecretPatternRepository secretPatternRepository;
    private final ThemeService themeService;
    private final ScanEngine scanEngine;
    private final ScanSettingsState settingsState;

    /** Creates settings over the live repositories and theme service. */
    public SettingsController(VulnerabilityRepository repository, FingerprintRepository fingerprintRepository,
                              SecretPatternRepository secretPatternRepository, ThemeService themeService) {
        this(repository, fingerprintRepository, secretPatternRepository, themeService, null, new ScanSettingsState());
    }

    public SettingsController(VulnerabilityRepository repository, FingerprintRepository fingerprintRepository,
                              SecretPatternRepository secretPatternRepository, ThemeService themeService,
                              ScanEngine scanEngine, ScanSettingsState settingsState) {
        this.repository = repository;
        this.fingerprintRepository = fingerprintRepository;
        this.secretPatternRepository = secretPatternRepository;
        this.themeService = themeService;
        this.scanEngine = scanEngine;
        this.settingsState = settingsState == null ? new ScanSettingsState() : settingsState;
    }

    @FXML private void initialize() {
        themeChoiceBox.getItems().setAll(ThemeService.Theme.values());
        themeChoiceBox.setValue(themeService.getCurrentTheme());
        themeChoiceBox.getSelectionModel().selectedItemProperty().addListener((obs, oldVal, newVal) -> {
            if (newVal != null) themeService.setTheme(newVal, themeChoiceBox.getScene());
        });
        bindPolicyControls();
        bindAuthControls();
        refresh();
    }

    private void bindPolicyControls() {
        if (maxPagesField != null) {
            maxPagesField.setText(String.valueOf(settingsState.getMaxPages()));
            maxPagesField.textProperty().addListener((o, a, b) -> settingsState.setMaxPages(parsePositiveInt(b, 30)));
        }
        if (maxDepthField != null) {
            maxDepthField.setText(String.valueOf(settingsState.getMaxDepth()));
            maxDepthField.textProperty().addListener((o, a, b) -> settingsState.setMaxDepth(parseNonNegativeInt(b, 2)));
        }
        if (maxRequestsField != null) {
            maxRequestsField.setText(String.valueOf(settingsState.getMaxRequests()));
            maxRequestsField.textProperty().addListener((o, a, b) -> settingsState.setMaxRequests(parsePositiveInt(b, 100)));
        }
        if (delayMillisField != null) {
            delayMillisField.setText(String.valueOf(settingsState.getRequestDelayMillis()));
            delayMillisField.textProperty().addListener((o, a, b) -> settingsState.setRequestDelayMillis(parseNonNegativeInt(b, 100)));
        }
        if (sameOriginCheckBox != null) {
            sameOriginCheckBox.setSelected(settingsState.isSameOriginOnly());
            sameOriginCheckBox.selectedProperty().addListener((o, a, b) -> settingsState.setSameOriginOnly(Boolean.TRUE.equals(b)));
        }
    }

    private void bindAuthControls() {
        if (authAutoDiscoverCheckBox != null) {
            authAutoDiscoverCheckBox.setSelected(settingsState.isAutoDiscoveryEnabled());
            authAutoDiscoverCheckBox.selectedProperty().addListener((o, a, b) -> settingsState.setAutoDiscoveryEnabled(Boolean.TRUE.equals(b)));
        }
        if (authEnabledCheckBox != null) {
            authEnabledCheckBox.setSelected(settingsState.isAuthRequired());
            authEnabledCheckBox.selectedProperty().addListener((o, a, b) -> settingsState.setAuthRequired(Boolean.TRUE.equals(b)));
        }
        if (authAutoRegisterCheckBox != null) {
            authAutoRegisterCheckBox.setSelected(settingsState.isAutoRegisterEnabled());
            authAutoRegisterCheckBox.selectedProperty().addListener((o, a, b) -> settingsState.setAutoRegisterEnabled(Boolean.TRUE.equals(b)));
        }
        if (authUsernameField != null) {
            authUsernameField.setText(settingsState.getUsername());
            authUsernameField.textProperty().addListener((o, a, b) -> settingsState.setUsername(b));
        }
        if (authPasswordField != null) {
            char[] existing = settingsState.getPassword();
            if (existing.length > 0) {
                authPasswordField.setText(new String(existing));
                java.util.Arrays.fill(existing, '\0');
            }
            authPasswordField.textProperty().addListener((o, a, b) ->
                    settingsState.setPassword(b == null ? new char[0] : b.toCharArray()));
        }
        if (authTestTargetField != null) {
            authTestTargetField.setText(settingsState.getLastTargetUrl());
        }
        if (authLoginUrlField != null) {
            authLoginUrlField.setText(settingsState.getLoginUrl());
            authLoginUrlField.textProperty().addListener((o, a, b) -> settingsState.setLoginUrl(b));
        }
        if (authProtectedProbeField != null) {
            authProtectedProbeField.setText(settingsState.getProtectedProbeUrl());
            authProtectedProbeField.textProperty().addListener((o, a, b) -> settingsState.setProtectedProbeUrl(b));
        }
        if (authUserFieldOverride != null) {
            authUserFieldOverride.setText(settingsState.getUsernameFieldOverride());
            authUserFieldOverride.textProperty().addListener((o, a, b) -> settingsState.setUsernameFieldOverride(b));
        }
        if (authPassFieldOverride != null) {
            authPassFieldOverride.setText(settingsState.getPasswordFieldOverride());
            authPassFieldOverride.textProperty().addListener((o, a, b) -> settingsState.setPasswordFieldOverride(b));
        }
        if (authSuccessIndicatorField != null) {
            authSuccessIndicatorField.setText(settingsState.getSuccessIndicator());
            authSuccessIndicatorField.textProperty().addListener((o, a, b) -> settingsState.setSuccessIndicator(b));
        }
        if (authAutoDiscoverCheckBox != null && authUserFieldOverride != null && authPassFieldOverride != null) {
            authUserFieldOverride.disableProperty().bind(authAutoDiscoverCheckBox.selectedProperty());
            authPassFieldOverride.disableProperty().bind(authAutoDiscoverCheckBox.selectedProperty());
        }
    }

    @FXML private void clearAuthCredentials() {
        settingsState.clearSecrets();
        if (authUsernameField != null) authUsernameField.clear();
        if (authPasswordField != null) authPasswordField.clear();
        if (authStateLabel != null) authStateLabel.setText(AuthState.NOT_CONFIGURED.toString());
        if (authDetailLabel != null) authDetailLabel.setText("In-memory credentials cleared.");
    }

    @FXML private void testAuthentication() {
        if (scanEngine == null) {
            alert(Alert.AlertType.WARNING, "Unavailable", "Scan engine is unavailable on this view.");
            return;
        }
        String loginUrl = authLoginUrlField == null || authLoginUrlField.getText() == null ? "" : authLoginUrlField.getText().trim();
        if (loginUrl.isBlank()) {
            alert(Alert.AlertType.WARNING, "Login URL required", "Enter a Manual Login URL override in Advanced Authentication Overrides to run an isolated auth test.");
            return;
        }
        String rawTarget = authTestTargetField != null && authTestTargetField.getText() != null && !authTestTargetField.getText().isBlank()
                ? authTestTargetField.getText().trim()
                : settingsState.getLastTargetUrl();
        if (rawTarget == null || rawTarget.isBlank()) {
            try {
                URI origin = OriginUtil.normalizeOrigin(URI.create(loginUrl));
                rawTarget = origin == null ? loginUrl : origin.toString();
            } catch (IllegalArgumentException ex) {
                rawTarget = loginUrl;
            }
        }
        try {
            UrlValidator.validate(rawTarget);
            UrlValidator.validate(loginUrl);
        } catch (InvalidTargetException ex) {
            alert(Alert.AlertType.WARNING, "Invalid URL", ex.getMessage());
            return;
        }
        if (!authTestActive.compareAndSet(false, true)) return;

        ScanPolicy policy = settingsState.toScanPolicy(false);
        AuthConfig effectiveAuth = settingsState.toAuthTestConfig();
        URI protectedProbe = parseOptionalUri(effectiveAuth.getProtectedProbeUrl());
        if (testAuthButton != null) testAuthButton.setDisable(true);
        if (authStateLabel != null) authStateLabel.setText(AuthState.AUTHENTICATING.toString());
        if (authDetailLabel != null) authDetailLabel.setText("Discovering login form and validating session...");

        final String targetUrl = rawTarget;
        UiTaskRunner.run("vulnscope-auth-test", () -> {
            try {
                var result = scanEngine.testAuthentication(targetUrl, policy, effectiveAuth, protectedProbe);
                if (result.session() != null) result.session().clear();
                return result;
            } finally {
                effectiveAuth.clearSecrets();
            }
        }, result -> {
            authTestActive.set(false);
            if (testAuthButton != null) testAuthButton.setDisable(false);
            if (authStateLabel != null) authStateLabel.setText(result.state().toString());
            if (authDetailLabel != null) {
                String msg = result.state() == AuthState.MFA_REQUIRED || result.state() == AuthState.AUTHENTICATION_INTERVENTION_REQUIRED
                        ? result.state() + ": " + (result.mfaReason() != null ? result.mfaReason() : result.summary())
                        : result.summary();
                authDetailLabel.setText(msg);
            }
            if (result.state() == AuthState.MFA_REQUIRED || result.state() == AuthState.AUTHENTICATION_INTERVENTION_REQUIRED) {
                alert(Alert.AlertType.INFORMATION, "Manual Intervention Required",
                        "Authentication stopped cleanly (" + result.state() + "). VulnScope never bypasses MFA, CAPTCHA, or verification gates.");
            }
        }, ex -> {
            authTestActive.set(false);
            if (testAuthButton != null) testAuthButton.setDisable(false);
            effectiveAuth.clearSecrets();
            if (authStateLabel != null) authStateLabel.setText(AuthState.AUTH_FAILED.toString());
            if (authDetailLabel != null) authDetailLabel.setText(ex == null ? "Authentication test failed." : ex.getMessage());
        });
    }

    @FXML private void reloadDataset() {
        repository.reload(); fingerprintRepository.reload(); secretPatternRepository.reload(); refresh();
        alert(Alert.AlertType.INFORMATION, "Datasets reloaded", "Definitions, fingerprints, and secret patterns reloaded.");
    }

    @FXML private void importDefinition() {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Import Vulnerability Definition");
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("JSON definition (*.json)", "*.json"));
        File selected = chooser.showOpenDialog(importButton.getScene().getWindow());
        if (selected == null) return;
        try {
            DefinitionImportResult result = repository.importDefinition(selected.toPath());
            if (result.successful()) alert(Alert.AlertType.INFORMATION, "Import successful", "Definition imported to " + result.destination());
            else alert(Alert.AlertType.ERROR, "Definition rejected", String.join("\n", result.errors()));
            refresh();
        } catch (IOException ex) {
            LOGGER.log(Level.WARNING, "Definition import failed", ex);
            alert(Alert.AlertType.ERROR, "Import failed", "The selected definition could not be read or stored.");
        }
    }

    private void refresh() {
        var statistics = repository.getStatistics(); var manifest = repository.getManifest();
        loadedLabel.setText(String.valueOf(statistics.getLoadedDefinitions())); cveLabel.setText(String.valueOf(statistics.getCveDefinitions()));
        genericLabel.setText(String.valueOf(statistics.getGenericDefinitions())); failedLabel.setText(String.valueOf(statistics.getFailedDefinitions()));
        fingerprintLabel.setText(String.valueOf(fingerprintRepository.getAll().size()));
        secretPatternLabel.setText(secretPatternRepository.getPatterns().size() + (secretPatternRepository.getFailedPatternCount() == 0 ? "" : " (" + secretPatternRepository.getFailedPatternCount() + " failed)"));
        datasetNameLabel.setText(manifest.getName()); versionLabel.setText(manifest.getVersion()); updatedLabel.setText(manifest.getUpdated());
        pathLabel.setText(repository.getUserDatasetPath().toString()); lastLoadedLabel.setText(TimeUtil.format(statistics.getLastLoaded()));
    }

    private static int parsePositiveInt(String raw, int fallback) {
        if (raw == null || raw.isBlank()) return fallback;
        try {
            int val = Integer.parseInt(raw.trim());
            return val > 0 ? val : fallback;
        } catch (NumberFormatException ex) {
            return fallback;
        }
    }

    private static int parseNonNegativeInt(String raw, int fallback) {
        if (raw == null || raw.isBlank()) return fallback;
        try {
            int val = Integer.parseInt(raw.trim());
            return val >= 0 ? val : fallback;
        } catch (NumberFormatException ex) {
            return fallback;
        }
    }

    private static URI parseOptionalUri(String raw) {
        if (raw == null || raw.isBlank()) return null;
        try { return URI.create(raw.trim()); }
        catch (IllegalArgumentException ex) { return null; }
    }

    private void alert(Alert.AlertType type, String header, String message) {
        Alert alert = new Alert(type); alert.setTitle("VulnScope"); alert.setHeaderText(header); alert.setContentText(message); alert.showAndWait();
    }
}
