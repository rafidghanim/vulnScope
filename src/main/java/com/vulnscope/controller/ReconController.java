package com.vulnscope.controller;

import com.vulnscope.model.ScanResult;
import com.vulnscope.model.SecretCandidate;
import com.vulnscope.service.ScanQueryService;
import com.vulnscope.util.OriginUtil;
import com.vulnscope.util.TimeUtil;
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

/** Site-scoped passive secret reconnaissance page. */
/** Presents only sanitized secret candidates belonging to the selected persisted scan. */
public class ReconController {
    @FXML private ListView<ScanResult> siteList;
    @FXML private TextField siteFilterField;
    @FXML private TextField sourceFilter;
    @FXML private TextField identifierFilter;
    @FXML private TextField patternFilter;
    @FXML private TextField searchField;
    @FXML private ChoiceBox<String> severityFilter;
    @FXML private ChoiceBox<String> confidenceFilter;
    @FXML private Label reconHeading;
    @FXML private Label statsLabel;
    @FXML private TableView<SecretCandidate> reconTable;
    @FXML private TableColumn<SecretCandidate, String> typeColumn;
    @FXML private TableColumn<SecretCandidate, String> identifierColumn;
    @FXML private TableColumn<SecretCandidate, String> valueColumn;
    @FXML private TableColumn<SecretCandidate, String> sourceColumn;
    @FXML private TableColumn<SecretCandidate, String> lineColumn;
    @FXML private TableColumn<SecretCandidate, String> confidenceColumn;
    @FXML private TableColumn<SecretCandidate, String> severityColumn;
    @FXML private Label detailTitle;
    @FXML private Label detailMetadata;
    @FXML private Label detailSnippet;
    @FXML private Button openEndpointButton;
    private final List<ScanResult> scans;
    private final ScanSelectionContext selection;
    private final Runnable endpointAction;
    private final ScanQueryService query = new ScanQueryService();
    private FilteredList<ScanResult> filteredSites;
    private FilteredList<SecretCandidate> filteredCandidates;
    private ScanResult selectedScan;

    /** Creates the site-scoped reconnaissance page and its endpoint-navigation callback. */
    public ReconController(List<ScanResult> scans, ScanSelectionContext selection, Runnable endpointAction) {
        this.scans = query.ordered(scans); this.selection = selection; this.endpointAction = endpointAction;
    }

    @FXML private void initialize() {
        typeColumn.setCellValueFactory(d -> text(d.getValue().getPatternName()));
        identifierColumn.setCellValueFactory(d -> text(d.getValue().getIdentifier()));
        valueColumn.setCellValueFactory(d -> text(d.getValue().getMaskedValue()));
        sourceColumn.setCellValueFactory(d -> text(OriginUtil.normalizedPath(d.getValue().getSourceUrl())));
        lineColumn.setCellValueFactory(d -> text(String.valueOf(d.getValue().getLineNumber())));
        confidenceColumn.setCellValueFactory(d -> text(String.format("%.0f%%", d.getValue().getConfidence())));
        severityColumn.setCellValueFactory(d -> text(d.getValue().getSeverity().toString()));
        severityColumn.setCellFactory(column -> severityCell());
        severityFilter.setItems(FXCollections.observableArrayList("All severities", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")); severityFilter.getSelectionModel().selectFirst();
        confidenceFilter.setItems(FXCollections.observableArrayList("All confidence", "LOW", "MEDIUM", "HIGH", "VERY HIGH")); confidenceFilter.getSelectionModel().selectFirst();
        filteredSites = new FilteredList<>(FXCollections.observableArrayList(scans)); siteList.setItems(filteredSites);
        siteList.setCellFactory(list -> new ListCell<>() {
            @Override protected void updateItem(ScanResult scan, boolean empty) {
                super.updateItem(scan, empty); setText(empty || scan == null ? null : query.origin(scan) + "\n" + TimeUtil.format(scan.getTimestamp())
                        + "\n" + scan.getSecretCandidates().size() + " secret exposure(s)");
            }
        });
        siteFilterField.textProperty().addListener((o,p,n) -> filterSites(n));
        siteList.getSelectionModel().selectedItemProperty().addListener((o,p,n) -> selectScan(n));
        for (var property : List.of(sourceFilter.textProperty(), identifierFilter.textProperty(), patternFilter.textProperty(), searchField.textProperty()))
            property.addListener((o,p,n) -> applyFilters());
        severityFilter.valueProperty().addListener((o,p,n) -> applyFilters()); confidenceFilter.valueProperty().addListener((o,p,n) -> applyFilters());
        reconTable.getSelectionModel().selectedItemProperty().addListener((o,p,n) -> show(n));
        openEndpointButton.disableProperty().bind(reconTable.getSelectionModel().selectedItemProperty().isNull());
        ScanResult initial = query.selected(scans, selection.getSelectedScanId()); if (initial != null) siteList.getSelectionModel().select(initial);
    }

    private void selectScan(ScanResult scan) {
        selectedScan = scan; selection.selectScan(scan);
        filteredCandidates = new FilteredList<>(FXCollections.observableArrayList(scan == null ? List.of() : scan.getSecretCandidates()));
        reconTable.setItems(filteredCandidates); reconHeading.setText("Recon — " + (scan == null ? "No scan selected" : query.origin(scan)));
        if (scan == null) statsLabel.setText("No scan selected");
        else {
            long scripts = scan.getEndpoints().stream().filter(e -> e.getUri().getPath().endsWith(".js")).count();
            long high = scan.getSecretCandidates().stream().filter(c -> c.getConfidence() >= 70).count();
            statsLabel.setText("Pages analyzed: " + scan.getPagesCrawled() + "   JavaScript files: " + scripts
                    + "   Secret candidates: " + scan.getSecretCandidates().size() + "   High confidence: " + high);
        }
        applyFilters();
        if (!reconTable.getItems().isEmpty()) reconTable.getSelectionModel().selectFirst();
        else show(null);
    }

    @FXML private void clearFilters() {
        sourceFilter.clear();
        identifierFilter.clear();
        patternFilter.clear();
        searchField.clear();
        severityFilter.getSelectionModel().selectFirst();
        confidenceFilter.getSelectionModel().selectFirst();
    }

    private void filterSites(String value) {
        String needle = lower(value); filteredSites.setPredicate(scan -> needle.isBlank() || (query.origin(scan) + " " + TimeUtil.format(scan.getTimestamp())).toLowerCase(Locale.ROOT).contains(needle));
    }
    private void applyFilters() {
        if (filteredCandidates == null) return;
        filteredCandidates.setPredicate(candidate -> contains(candidate.getSourceUrl().toString(), sourceFilter.getText())
                && contains(candidate.getIdentifier(), identifierFilter.getText()) && contains(candidate.getPatternId(), patternFilter.getText())
                && ("All severities".equals(severityFilter.getValue()) || candidate.getSeverity().toString().equals(severityFilter.getValue()))
                && ("All confidence".equals(confidenceFilter.getValue()) || confidenceLabel(candidate.getConfidence()).equals(confidenceFilter.getValue()))
                && contains(candidate.getPatternName() + " " + candidate.getIdentifier() + " " + candidate.getMaskedValue(), searchField.getText()));
    }
    private void show(SecretCandidate candidate) {
        if (candidate == null) {
            detailTitle.setText("Select an exposure");
            detailMetadata.setText("");
            detailSnippet.setText("—");
            return;
        }
        detailTitle.setText(candidate.getPatternName());
        detailMetadata.setText("Pattern: " + candidate.getPatternId() + "\nIdentifier: " + candidate.getIdentifier() + "\nValue: " + candidate.getMaskedValue()
                + "\nSource: " + candidate.getSourceUrl() + ":" + candidate.getLineNumber() + ":" + candidate.getColumn()
                + "\nSeverity: " + candidate.getSeverity() + "\nConfidence: " + String.format("%.0f%%", candidate.getConfidence())
                + "\nObserved sources: " + candidate.getSourceUrls().size());
        detailSnippet.setText(candidate.getSanitizedSnippet());
    }
    @FXML private void openSourceEndpoint() {
        SecretCandidate candidate = reconTable.getSelectionModel().getSelectedItem(); if (candidate == null || selectedScan == null) return;
        selectedScan.getEndpoints().stream().filter(endpoint -> OriginUtil.normalizedPath(endpoint.getUri()).equals(OriginUtil.normalizedPath(candidate.getSourceUrl())))
                .findFirst().ifPresent(endpoint -> { selection.selectEndpoint(endpoint); endpointAction.run(); });
    }
    private TableCell<SecretCandidate, String> severityCell() {
        return new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                getStyleClass().removeAll("severity-info", "severity-low", "severity-medium", "severity-high", "severity-critical");
                if (empty || item == null) { setText(null); return; }
                setText(item);
                getStyleClass().add("severity-" + item.toLowerCase(Locale.ROOT));
            }
        };
    }

    private String confidenceLabel(double value) { return value >= 90 ? "VERY HIGH" : value >= 70 ? "HIGH" : value >= 40 ? "MEDIUM" : "LOW"; }
    private boolean contains(String value, String queryText) { return lower(value).contains(lower(queryText)); }
    private String lower(String value) { return value == null ? "" : value.trim().toLowerCase(Locale.ROOT); }
    private ReadOnlyStringWrapper text(String value) { return new ReadOnlyStringWrapper(value == null ? "—" : value); }
}
