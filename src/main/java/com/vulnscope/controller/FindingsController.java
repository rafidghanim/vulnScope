package com.vulnscope.controller;

import com.vulnscope.model.Evidence;
import com.vulnscope.model.Endpoint;
import com.vulnscope.model.Finding;
import com.vulnscope.model.FindingStatus;
import com.vulnscope.model.ScanResult;
import com.vulnscope.model.VulnerabilityCategory;
import com.vulnscope.service.HistoryService;
import com.vulnscope.service.ScanQueryService;
import com.vulnscope.util.OriginUtil;
import com.vulnscope.util.TimeUtil;
import java.net.URI;
import java.util.List;
import java.util.Locale;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.transformation.FilteredList;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.ChoiceBox;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.ListView;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;

/** Site/scan-scoped filterable findings view with cross-navigation to source endpoints. */
public class FindingsController {
    @FXML private ListView<ScanResult> siteList;
    @FXML private Label headingLabel;
    @FXML private Label filterCountLabel;
    @FXML private ChoiceBox<String> severityFilter;
    @FXML private ChoiceBox<String> verificationFilter;
    @FXML private ChoiceBox<String> categoryFilter;
    @FXML private ChoiceBox<String> accessFilter;
    @FXML private ChoiceBox<String> technologyFilter;
    @FXML private ChoiceBox<String> confidenceFilter;
    @FXML private TextField searchField;
    @FXML private TableView<Finding> findingsTable;
    @FXML private TableColumn<Finding, String> severityColumn;
    @FXML private TableColumn<Finding, String> verificationColumn;
    @FXML private TableColumn<Finding, String> accessColumn;
    @FXML private TableColumn<Finding, String> titleColumn;
    @FXML private TableColumn<Finding, String> endpointColumn;
    @FXML private TableColumn<Finding, String> idColumn;
    @FXML private TableColumn<Finding, String> confidenceColumn;
    @FXML private TableColumn<Finding, String> statusColumn;
    @FXML private Label detailTitle;
    @FXML private Label detailMetadata;
    @FXML private Label detailDescription;
    @FXML private Label detailEvidence;
    @FXML private Label detailRecommendation;
    @FXML private Label detailReferences;
    @FXML private Button openEndpointButton;
    @FXML private Button confirmButton;
    @FXML private Button falsePositiveButton;
    @FXML private Button resetStatusButton;
    private final List<ScanResult> scans;
    private final ScanSelectionContext selection;
    private final boolean cveOnly;
    private final Runnable endpointAction;
    private final HistoryService historyService;
    private final Runnable onHistoryChanged;
    private final ScanQueryService query = new ScanQueryService();
    private FilteredList<Finding> filtered;
    private ScanResult selectedScan;
    private Endpoint endpointScope;

    /**
     * Creates either the general findings page or the CVE-only projection of the same data.
     */
    public FindingsController(List<ScanResult> scans, ScanSelectionContext selection, boolean cveOnly, Runnable endpointAction) {
        this(scans, selection, cveOnly, endpointAction, null, null);
    }

    public FindingsController(List<ScanResult> scans, ScanSelectionContext selection, boolean cveOnly,
                              Runnable endpointAction, HistoryService historyService, Runnable onHistoryChanged) {
        this.scans = query.ordered(scans);
        this.selection = selection;
        this.cveOnly = cveOnly;
        this.endpointAction = endpointAction;
        this.historyService = historyService;
        this.onHistoryChanged = onHistoryChanged;
    }

    @FXML private void initialize() {
        severityColumn.setCellValueFactory(d -> text(d.getValue().getSeverity().toString()));
        severityColumn.setCellFactory(column -> severityCell());
        verificationColumn.setCellValueFactory(d -> text(d.getValue().getVerificationStatus() == null
                ? "DETECTED" : d.getValue().getVerificationStatus().toString()));
        if (accessColumn != null) {
            accessColumn.setCellValueFactory(d -> text(d.getValue().getAccessContext().toString()));
        }
        titleColumn.setCellValueFactory(d -> text(d.getValue().getTitle()));
        endpointColumn.setCellValueFactory(d -> text(path(d.getValue().getEndpoint())));
        idColumn.setCellValueFactory(d -> text(d.getValue().getDefinitionId()));
        confidenceColumn.setCellValueFactory(d -> text(String.format("%.0f%%", d.getValue().getConfidence())));
        statusColumn.setCellValueFactory(d -> text(d.getValue().getStatus().toString().replace('_', ' ')));

        severityFilter.setItems(FXCollections.observableArrayList("All severities", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"));
        verificationFilter.setItems(FXCollections.observableArrayList("All verification", "VERIFIED", "POTENTIAL", "DETECTED", "NOT_REPRODUCIBLE"));
        categoryFilter.setItems(FXCollections.observableArrayList("All categories", "CVE", "SECRET_EXPOSURE", "SECURITY_MISCONFIGURATION", "INFORMATION_DISCLOSURE", "TLS", "COOKIE", "HEADER", "TECHNOLOGY"));
        if (accessFilter != null) {
            accessFilter.setItems(FXCollections.observableArrayList("All access", "GUEST", "AUTHENTICATED"));
            accessFilter.getSelectionModel().selectFirst();
            accessFilter.valueProperty().addListener((o, p, n) -> applyFilter());
        }
        confidenceFilter.setItems(FXCollections.observableArrayList("All confidence", "LOW", "MEDIUM", "HIGH", "VERY HIGH"));
        severityFilter.getSelectionModel().selectFirst();
        verificationFilter.getSelectionModel().selectFirst();
        categoryFilter.getSelectionModel().select(cveOnly ? "CVE" : "All categories");
        confidenceFilter.getSelectionModel().selectFirst();

        siteList.setItems(FXCollections.observableArrayList(scans));
        siteList.setCellFactory(list -> new ListCell<>() {
            @Override protected void updateItem(ScanResult scan, boolean empty) {
                super.updateItem(scan, empty);
                setText(empty || scan == null ? null : query.origin(scan) + "\n" + TimeUtil.format(scan.getTimestamp()) + "\n" + scan.getFindings().size() + " findings");
            }
        });
        siteList.getSelectionModel().selectedItemProperty().addListener((o, p, n) -> selectScan(n));
        for (var choice : List.of(severityFilter, verificationFilter, categoryFilter, technologyFilter, confidenceFilter)) {
            choice.valueProperty().addListener((o, p, n) -> applyFilter());
        }
        searchField.textProperty().addListener((o, p, n) -> applyFilter());
        findingsTable.getSelectionModel().selectedItemProperty().addListener((o, p, n) -> show(n));
        var noSelection = findingsTable.getSelectionModel().selectedItemProperty().isNull();
        openEndpointButton.disableProperty().bind(noSelection);
        confirmButton.disableProperty().bind(noSelection);
        falsePositiveButton.disableProperty().bind(noSelection);
        resetStatusButton.disableProperty().bind(noSelection);

        endpointScope = selection.getSelectedEndpoint();
        ScanResult initial = query.selected(scans, selection.getSelectedScanId());
        if (initial != null) siteList.getSelectionModel().select(initial);
    }

    private void selectScan(ScanResult scan) {
        selectedScan = scan;
        selection.selectScan(scan);
        if (endpointScope != null && (scan == null || !OriginUtil.normalizeOrigin(endpointScope.getUri()).equals(query.origin(scan)))) {
            endpointScope = null;
        }
        filtered = new FilteredList<>(FXCollections.observableArrayList(scan == null ? List.of() : scan.getFindings()));
        findingsTable.setItems(filtered);
        technologyFilter.setItems(FXCollections.observableArrayList("All technologies"));
        if (scan != null) {
            scan.getFindings().stream().map(Finding::getTechnology).filter(v -> v != null && !v.isBlank()).distinct().sorted().forEach(technologyFilter.getItems()::add);
        }
        technologyFilter.getSelectionModel().selectFirst();
        headingLabel.setText((cveOnly ? "Potential CVE Matches" : "Potential Findings") + " — " + (scan == null ? "No scan selected" : query.origin(scan))
                + (endpointScope == null ? "" : " • " + OriginUtil.normalizedPath(endpointScope.getUri())));
        applyFilter();
        if (!findingsTable.getItems().isEmpty()) {
            findingsTable.getSelectionModel().selectFirst();
        } else {
            show(null);
        }
    }

    @FXML private void clearFilters() {
        severityFilter.getSelectionModel().selectFirst();
        verificationFilter.getSelectionModel().selectFirst();
        categoryFilter.getSelectionModel().select(cveOnly ? "CVE" : "All categories");
        if (accessFilter != null) accessFilter.getSelectionModel().selectFirst();
        technologyFilter.getSelectionModel().selectFirst();
        confidenceFilter.getSelectionModel().selectFirst();
        searchField.clear();
    }

    private void applyFilter() {
        if (filtered == null) return;
        filtered.setPredicate(finding -> (!cveOnly || finding.getCategory() == VulnerabilityCategory.CVE)
                && selected(severityFilter, "All severities", finding.getSeverity().toString())
                && selected(verificationFilter, "All verification", finding.getVerificationStatus() == null ? "DETECTED" : finding.getVerificationStatus().toString())
                && selected(categoryFilter, "All categories", finding.getCategory().toString())
                && (accessFilter == null || selected(accessFilter, "All access", finding.getAccessContext().toString()))
                && selected(technologyFilter, "All technologies", finding.getTechnology())
                && selected(confidenceFilter, "All confidence", finding.getConfidenceLabel())
                && (endpointScope == null || path(finding.getEndpoint()).equals(OriginUtil.normalizedPath(endpointScope.getUri())))
                && contains(finding.getTitle() + " " + finding.getDefinitionId() + " " + finding.getEndpoint(), searchField.getText()));
        int total = selectedScan == null ? 0 : selectedScan.getFindings().size();
        filterCountLabel.setText(selectedScan == null ? "" : filtered.size() + " of " + total + " findings");
    }

    private void show(Finding finding) {
        if (finding == null) {
            detailTitle.setText("Select a finding");
            detailMetadata.setText("");
            detailDescription.setText("—");
            detailEvidence.setText("—");
            detailRecommendation.setText("—");
            detailReferences.setText("—");
            return;
        }
        detailTitle.setText(finding.getTitle());
        String verif = finding.formatVerificationDetails();
        detailMetadata.setText(finding.getSeverity() + " • CVSS " + String.format("%.1f", finding.getCvss())
                + " • " + String.format("%.0f%% %s confidence", finding.getConfidence(), finding.getConfidenceLabel()) + " • " + finding.getStatus()
                + " • Access: " + finding.getAccessContext()
                + (finding.getVerificationStatus() == null ? "" : " • Verification: " + finding.getVerificationStatus())
                + "\nOrigin: " + finding.getOrigin() + "\nEndpoint: " + finding.getEndpoint() + "\nCVE / ID: " + finding.getDefinitionId());
        detailDescription.setText(verif.isEmpty() ? finding.getDescription() : finding.getDescription() + "\n\n" + verif);
        detailEvidence.setText(String.join("\n", finding.getEvidence().stream().map(this::evidence).toList()));
        detailRecommendation.setText(finding.getRecommendation());
        detailReferences.setText(finding.getReferences().isEmpty() ? "No external reference supplied." : String.join("\n", finding.getReferences()));
    }

    @FXML private void confirmFinding() { updateTriageStatus(FindingStatus.MANUALLY_CONFIRMED); }
    @FXML private void markFalsePositive() { updateTriageStatus(FindingStatus.FALSE_POSITIVE); }
    @FXML private void resetFindingStatus() { updateTriageStatus(FindingStatus.POTENTIAL); }

    private void updateTriageStatus(FindingStatus status) {
        Finding finding = findingsTable.getSelectionModel().getSelectedItem();
        if (finding == null || selectedScan == null) return;
        finding.setStatus(status);
        findingsTable.refresh();
        show(finding);
        if (historyService != null) {
            final String scanId = selectedScan.getId();
            final String findingId = finding.getId();
            UiTaskRunner.run("vulnscope-finding-triage",
                    () -> historyService.updateFindingStatus(scanId, findingId, status),
                    updated -> {
                        if (Boolean.TRUE.equals(updated) && onHistoryChanged != null) onHistoryChanged.run();
                    },
                    ex -> { });
        }
    }

    @FXML private void openSourceEndpoint() {
        Finding finding = findingsTable.getSelectionModel().getSelectedItem();
        if (finding == null || selectedScan == null) return;
        selectedScan.getEndpoints().stream().filter(endpoint -> path(finding.getEndpoint()).equals(OriginUtil.normalizedPath(endpoint.getUri())))
                .findFirst().ifPresent(endpoint -> { selection.selectEndpoint(endpoint); endpointAction.run(); });
    }

    private TableCell<Finding, String> severityCell() {
        return new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                getStyleClass().removeAll("severity-info", "severity-low", "severity-medium", "severity-high", "severity-critical");
                if (empty || item == null) {
                    setText(null);
                    return;
                }
                setText(item);
                getStyleClass().add("severity-" + item.toLowerCase(Locale.ROOT));
            }
        };
    }

    private boolean selected(ChoiceBox<String> box, String all, String value) { return all.equals(box.getValue()) || java.util.Objects.equals(box.getValue(), value); }
    private String evidence(Evidence item) { return "• " + item.getType() + " — " + item.getValue() + "\n  " + item.getExplanation(); }
    private String path(String value) { try { return OriginUtil.normalizedPath(URI.create(value)); } catch (RuntimeException ex) { return value == null ? "—" : value; } }
    private boolean contains(String value, String queryText) { return queryText == null || queryText.isBlank() || value.toLowerCase(Locale.ROOT).contains(queryText.trim().toLowerCase(Locale.ROOT)); }
    private ReadOnlyStringWrapper text(String value) { return new ReadOnlyStringWrapper(value == null ? "—" : value); }
}
