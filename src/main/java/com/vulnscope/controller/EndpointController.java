package com.vulnscope.controller;

import com.vulnscope.model.Endpoint;
import com.vulnscope.model.Finding;
import com.vulnscope.model.ScanResult;
import com.vulnscope.model.VulnerabilityCategory;
import com.vulnscope.service.ScanQueryService;
import com.vulnscope.util.OriginUtil;
import com.vulnscope.util.TimeUtil;
import java.net.URI;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import javafx.animation.PauseTransition;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.transformation.FilteredList;
import javafx.fxml.FXML;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.ListView;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.util.Duration;

/** Site/scan-scoped endpoint explorer. */
/**
 * Presents scan-scoped endpoint discovery in a site/scan master-detail view.
 *
 * <p>Filtering, selection, clipboard/browser actions, and cross-page navigation live here;
 * endpoint identity and aggregation remain in service and utility classes.</p>
 */
public class EndpointController {
    @FXML private TextField siteFilterField;
    @FXML private ListView<ScanResult> siteList;
    @FXML private TextField endpointSearchField;
    @FXML private Label endpointHeading;
    @FXML private Label statisticsLabel;
    @FXML private TableView<Endpoint> endpointTable;
    @FXML private TableColumn<Endpoint, String> methodColumn;
    @FXML private TableColumn<Endpoint, String> endpointColumn;
    @FXML private TableColumn<Endpoint, String> statusColumn;
    @FXML private TableColumn<Endpoint, String> parametersColumn;
    @FXML private TableColumn<Endpoint, String> contentTypeColumn;
    @FXML private TableColumn<Endpoint, String> sourceColumn;
    @FXML private TableColumn<Endpoint, String> accessColumn;
    @FXML private TableColumn<Endpoint, String> depthColumn;
    @FXML private TableColumn<Endpoint, String> findingsColumn;
    @FXML private Label urlLabel;
    @FXML private Label detailLabel;
    @FXML private Button copyButton;
    @FXML private Button openBrowserButton;
    @FXML private Button metadataButton;
    private final List<ScanResult> scans;
    private final ScanSelectionContext selection;
    private final Runnable findingsAction;
    private final Runnable reconAction;
    private final ScanQueryService query = new ScanQueryService();
    private FilteredList<ScanResult> filteredSites;
    private FilteredList<Endpoint> filteredEndpoints;
    private ScanResult selectedScan;

    /** Creates the page over an immutable ordered view of persisted scan instances. */
    public EndpointController(List<ScanResult> scans, ScanSelectionContext selection, Runnable findingsAction, Runnable reconAction) {
        this.scans = query.ordered(scans); this.selection = selection;
        this.findingsAction = findingsAction; this.reconAction = reconAction;
    }

    @FXML private void initialize() {
        methodColumn.setCellValueFactory(d -> text(d.getValue().getMethod()));
        methodColumn.setCellFactory(column -> methodCell());
        endpointColumn.setCellValueFactory(d -> text(OriginUtil.normalizedPath(d.getValue().getUri())));
        statusColumn.setCellValueFactory(d -> text(d.getValue().getStatusCode() == 0 ? "—" : String.valueOf(d.getValue().getStatusCode())));
        statusColumn.setCellFactory(column -> statusCell());
        parametersColumn.setCellValueFactory(d -> text(d.getValue().getParameters().isEmpty() ? "—" : String.join(", ", d.getValue().getParameters())));
        contentTypeColumn.setCellValueFactory(d -> text(value(d.getValue().getContentType())));
        sourceColumn.setCellValueFactory(d -> text(d.getValue().getSource() == null ? "—" : d.getValue().getSource().toString()));
        if (accessColumn != null) {
            accessColumn.setCellValueFactory(d -> text(d.getValue().getAccessContext() + " / " + d.getValue().getAuthClassification()));
        }
        depthColumn.setCellValueFactory(d -> text(String.valueOf(d.getValue().getDepth())));
        findingsColumn.setCellValueFactory(d -> text(String.valueOf(relatedFindings(d.getValue()).size())));
        filteredSites = new FilteredList<>(FXCollections.observableArrayList(scans));
        siteList.setItems(filteredSites);
        siteList.setCellFactory(list -> new ListCell<>() {
            @Override protected void updateItem(ScanResult scan, boolean empty) {
                super.updateItem(scan, empty);
                if (empty || scan == null) setText(null);
                else setText(query.origin(scan) + "\n" + TimeUtil.format(scan.getTimestamp()) + "\n"
                        + scan.getEndpoints().size() + " endpoints • " + scan.getFindings().size() + " findings • "
                        + scan.getSecretCandidates().size() + " secret exposure(s)");
            }
        });
        siteFilterField.textProperty().addListener((o, p, n) -> filterSites(n));
        siteList.getSelectionModel().selectedItemProperty().addListener((o, p, scan) -> selectScan(scan));
        endpointSearchField.textProperty().addListener((o, p, n) -> filterEndpoints(n));
        endpointTable.getSelectionModel().selectedItemProperty().addListener((o, p, endpoint) -> show(endpoint));
        ScanResult initial = query.selected(scans, selection.getSelectedScanId());
        if (initial != null) siteList.getSelectionModel().select(initial);
    }

    private void selectScan(ScanResult scan) {
        selectedScan = scan;
        selection.selectScan(scan);
        List<Endpoint> endpoints = scan == null ? List.of() : scan.getEndpoints();
        filteredEndpoints = new FilteredList<>(FXCollections.observableArrayList(endpoints));
        endpointTable.setItems(filteredEndpoints);
        endpointHeading.setText("Endpoints — " + (scan == null ? "No scan selected" : query.origin(scan)));
        updateStatistics(); filterEndpoints(endpointSearchField.getText());
        Endpoint wanted = selection.getSelectedEndpoint();
        if (wanted != null) endpointTable.getItems().stream().filter(endpoint -> OriginUtil.endpointIdentity(endpoint.getUri(), endpoint.getMethod())
                .equals(OriginUtil.endpointIdentity(wanted.getUri(), wanted.getMethod()))).findFirst().ifPresent(endpointTable.getSelectionModel()::select);
        if (endpointTable.getSelectionModel().getSelectedItem() == null && !endpointTable.getItems().isEmpty()) endpointTable.getSelectionModel().selectFirst();
    }

    private void filterSites(String queryText) {
        String needle = queryText == null ? "" : queryText.toLowerCase(Locale.ROOT).trim();
        filteredSites.setPredicate(scan -> needle.isBlank() || (query.origin(scan) + " " + TimeUtil.format(scan.getTimestamp())).toLowerCase(Locale.ROOT).contains(needle));
    }

    private void filterEndpoints(String queryText) {
        if (filteredEndpoints == null) return;
        String needle = queryText == null ? "" : queryText.toLowerCase(Locale.ROOT).trim();
        filteredEndpoints.setPredicate(endpoint -> needle.isBlank() || (endpoint.getMethod() + " " + OriginUtil.normalizedPath(endpoint.getUri())
                + " " + String.join(" ", endpoint.getParameters())).toLowerCase(Locale.ROOT).contains(needle));
    }

    private void updateStatistics() {
        if (selectedScan == null) { statisticsLabel.setText("No scan selected"); return; }
        long get = selectedScan.getEndpoints().stream().filter(e -> "GET".equals(e.getMethod())).count();
        long post = selectedScan.getEndpoints().stream().filter(e -> "POST".equals(e.getMethod())).count();
        long parameters = selectedScan.getEndpoints().stream().flatMap(e -> e.getParameters().stream()).distinct().count();
        long scripts = selectedScan.getEndpoints().stream().filter(e -> e.getUri().getPath().endsWith(".js")).count();
        statisticsLabel.setText("Endpoints: " + selectedScan.getEndpoints().size() + "   GET: " + get + "   POST: " + post
                + "   Parameters: " + parameters + "   Forms: " + selectedScan.getForms().size() + "   JavaScript: " + scripts
                + "   Findings: " + selectedScan.getFindings().size() + "   Secret exposures: " + selectedScan.getSecretCandidates().size());
    }

    private void show(Endpoint endpoint) {
        selection.selectEndpoint(endpoint);
        boolean none = endpoint == null;
        copyButton.setDisable(none);
        openBrowserButton.setDisable(none);
        metadataButton.setDisable(none);
        if (none) { urlLabel.setText("Select an endpoint"); detailLabel.setText(""); return; }
        List<Finding> related = relatedFindings(endpoint);
        long secretFindings = related.stream().filter(f -> f.getCategory() == VulnerabilityCategory.SECRET_EXPOSURE).count();
        urlLabel.setText(endpoint.getMethod() + " " + OriginUtil.normalizedPath(endpoint.getUri()));
        URI origin = endpoint.getOrigin() == null ? OriginUtil.normalizeOrigin(endpoint.getUri()) : endpoint.getOrigin();
        detailLabel.setText("Full URL: " + endpoint.getUri() + "\nOrigin: " + origin + "\nMethod: " + endpoint.getMethod()
                + "\nStatus: " + (endpoint.getStatusCode() == 0 ? "Not requested" : endpoint.getStatusCode())
                + "\nParameters: " + (endpoint.getParameters().isEmpty() ? "None" : String.join(", ", endpoint.getParameters()))
                + "\nContent-Type: " + value(endpoint.getContentType()) + "\nSource: " + endpoint.getSource()
                + "\nAccess Context: " + endpoint.getAccessContext() + " (" + endpoint.getAuthClassification() + ")"
                + "\nDepth: " + endpoint.getDepth()
                + "\nDiscovered From: " + (endpoint.getDiscoveredFrom() == null ? "Target input" : endpoint.getDiscoveredFrom())
                + "\nRelated Findings: " + related.size() + "\nSecret Exposure Findings: " + secretFindings + formDetails(endpoint) + tlsDetails(endpoint));
    }

    private List<Finding> relatedFindings(Endpoint endpoint) {
        if (selectedScan == null || endpoint == null) return List.of();
        return selectedScan.getFindings().stream().filter(finding -> {
            try { return OriginUtil.normalizedPath(URI.create(finding.getEndpoint())).equals(OriginUtil.normalizedPath(endpoint.getUri())); }
            catch (RuntimeException ex) { return false; }
        }).toList();
    }

    @FXML private void copyUrl() {
        Endpoint endpoint = endpointTable.getSelectionModel().getSelectedItem(); if (endpoint == null) return;
        ClipboardContent content = new ClipboardContent(); content.putString(endpoint.getUri().toString()); Clipboard.getSystemClipboard().setContent(content);
        copyButton.setText("Copied!");
        PauseTransition reset = new PauseTransition(Duration.seconds(1.5));
        reset.setOnFinished(e -> copyButton.setText("Copy URL"));
        reset.play();
    }
    @FXML private void openInBrowser() {
        Endpoint endpoint = endpointTable.getSelectionModel().getSelectedItem();
        if (endpoint == null || endpoint.getUri() == null) return;
        List<String> command = buildBrowserCommand(endpoint.getUri(), System.getProperty("os.name", ""));
        if (command.isEmpty()) {
            new Alert(Alert.AlertType.WARNING, "Only HTTP and HTTPS endpoints can be opened in the system browser.").showAndWait();
            return;
        }
        launchBrowserAsync(command, () -> Platform.runLater(() -> new Alert(Alert.AlertType.WARNING,
                "The endpoint could not be opened in the system browser.").showAndWait()));
    }

    static Thread launchBrowserAsync(List<String> command, Runnable onFailure) {
        return UiTaskRunner.runDaemon("vulnscope-browser-launch", () -> {
            try {
                Process process = new ProcessBuilder(command)
                        .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                        .redirectError(ProcessBuilder.Redirect.DISCARD)
                        .start();
                if (process.waitFor(5, TimeUnit.SECONDS) && process.exitValue() != 0 && onFailure != null) {
                    onFailure.run();
                }
            } catch (Exception ex) {
                if (onFailure != null) onFailure.run();
            }
        });
    }

    static List<String> buildBrowserCommand(URI uri, String osName) {
        if (uri == null || uri.getScheme() == null) return List.of();
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"http".equals(scheme) && !"https".equals(scheme)) return List.of();
        String os = osName == null ? "" : osName.toLowerCase(Locale.ROOT);
        String target = uri.toString();
        if (os.contains("win")) return List.of("rundll32", "url.dll,FileProtocolHandler", target);
        if (os.contains("mac")) return List.of("open", target);
        return List.of("xdg-open", target);
    }
    @FXML private void viewRelatedFindings() { if (selectedScan != null) findingsAction.run(); }
    @FXML private void viewReconResults() { if (selectedScan != null) reconAction.run(); }
    @FXML private void viewResponseMetadata() {
        Endpoint endpoint = endpointTable.getSelectionModel().getSelectedItem();
        if (endpoint == null) return;
        Alert metadata = new Alert(Alert.AlertType.INFORMATION);
        metadata.setTitle("VulnScope");
        metadata.setHeaderText("Response Metadata — " + OriginUtil.normalizedPath(endpoint.getUri()));
        metadata.setContentText("Method: " + endpoint.getMethod() + "\nStatus: "
                + (endpoint.getStatusCode() == 0 ? "Not requested" : endpoint.getStatusCode())
                + "\nContent-Type: " + value(endpoint.getContentType()) + "\nSource: " + endpoint.getSource()
                + "\nAccess Context: " + endpoint.getAccessContext() + " (" + endpoint.getAuthClassification() + ")"
                + "\nDepth: " + endpoint.getDepth() + "\nDiscovered From: "
                + (endpoint.getDiscoveredFrom() == null ? "Target input" : endpoint.getDiscoveredFrom()));
        metadata.showAndWait();
    }

    private String formDetails(Endpoint endpoint) {
        if (selectedScan == null) return "";
        return selectedScan.getForms().stream().filter(form -> endpoint.getUri().equals(form.getAction())).findFirst()
                .map(form -> "\n\nForm inputs: " + String.join(", ", form.getInputs().entrySet().stream().map(e -> e.getKey() + " [" + value(e.getValue()) + "]").toList())).orElse("");
    }
    private String tlsDetails(Endpoint endpoint) {
        if (selectedScan == null || selectedScan.getTlsMetadata() == null || !"https".equalsIgnoreCase(endpoint.getUri().getScheme())) return "";
        var tls = selectedScan.getTlsMetadata();
        return "\n\nTLS: " + value(tls.getProtocol()) + "\nCertificate: " + value(tls.getCertificateSubject()) + "\nIssuer: " + value(tls.getIssuer())
                + "\nValid until: " + tls.getValidUntil() + "\nDays remaining: " + tls.getDaysRemaining() + "\nHostname match: " + (tls.isHostnameMatch() ? "Yes" : "No");
    }
    private TableCell<Endpoint, String> methodCell() {
        return new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                getStyleClass().removeAll("method-get", "method-post");
                if (empty || item == null) { setText(null); return; }
                setText(item);
                if ("GET".equalsIgnoreCase(item)) getStyleClass().add("method-get");
                else if ("POST".equalsIgnoreCase(item)) getStyleClass().add("method-post");
            }
        };
    }

    private TableCell<Endpoint, String> statusCell() {
        return new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                getStyleClass().removeAll("http-ok", "http-redirect", "http-warn", "http-error");
                if (empty || item == null) { setText(null); return; }
                setText(item);
                if (item.startsWith("2")) getStyleClass().add("http-ok");
                else if (item.startsWith("3")) getStyleClass().add("http-redirect");
                else if (item.startsWith("4")) getStyleClass().add("http-warn");
                else if (item.startsWith("5")) getStyleClass().add("http-error");
            }
        };
    }

    private ReadOnlyStringWrapper text(String value) { return new ReadOnlyStringWrapper(value(value)); }
    private String value(String value) { return value == null || value.isBlank() ? "—" : value; }
}
