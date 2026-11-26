package com.vulnscope.controller;

import com.vulnscope.model.ScanResult;
import com.vulnscope.model.Technology;
import com.vulnscope.service.ScanQueryService;
import com.vulnscope.util.TimeUtil;
import java.util.List;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.fxml.FXML;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.ListView;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;

/** Scan-scoped technology fingerprints and evidence. */
/** Displays fingerprint observations and evidence for one selected scan instance. */
public class TechnologyController {
    @FXML private ListView<ScanResult> siteList;
    @FXML private Label headingLabel;
    @FXML private TableView<Technology> technologyTable;
    @FXML private TableColumn<Technology, String> nameColumn;
    @FXML private TableColumn<Technology, String> versionColumn;
    @FXML private TableColumn<Technology, String> categoryColumn;
    @FXML private TableColumn<Technology, String> confidenceColumn;
    @FXML private TableColumn<Technology, String> evidenceCountColumn;
    @FXML private Label detailTitle;
    @FXML private Label evidenceLabel;
    private final List<ScanResult> scans;
    private final ScanSelectionContext selection;
    private final ScanQueryService query = new ScanQueryService();

    public TechnologyController(List<ScanResult> scans, ScanSelectionContext selection) { this.scans = query.ordered(scans); this.selection = selection; }
    @FXML private void initialize() {
        nameColumn.setCellValueFactory(d -> text(d.getValue().getName())); versionColumn.setCellValueFactory(d -> text(value(d.getValue().getVersion())));
        categoryColumn.setCellValueFactory(d -> text(d.getValue().getType().toString().replace('_', ' ')));
        confidenceColumn.setCellValueFactory(d -> text(String.format("%.0f%% • %s", d.getValue().getConfidence(), confidenceLabel(d.getValue().getConfidence()))));
        evidenceCountColumn.setCellValueFactory(d -> text(String.valueOf(d.getValue().getEvidence().size())));
        siteList.setItems(FXCollections.observableArrayList(scans));
        siteList.setCellFactory(list -> new ListCell<>() { @Override protected void updateItem(ScanResult scan, boolean empty) {
            super.updateItem(scan, empty); setText(empty || scan == null ? null : query.origin(scan) + "\n" + TimeUtil.format(scan.getTimestamp()) + "\n" + scan.getTechnologies().size() + " technologies");
        }});
        siteList.getSelectionModel().selectedItemProperty().addListener((o,p,scan) -> select(scan));
        technologyTable.getSelectionModel().selectedItemProperty().addListener((o,p,technology) -> show(technology));
        ScanResult initial = query.selected(scans, selection.getSelectedScanId()); if (initial != null) siteList.getSelectionModel().select(initial);
    }
    private void select(ScanResult scan) {
        selection.selectScan(scan); headingLabel.setText("Technologies — " + (scan == null ? "No scan selected" : query.origin(scan)));
        technologyTable.setItems(FXCollections.observableArrayList(scan == null ? List.of() : scan.getTechnologies()));
        if (!technologyTable.getItems().isEmpty()) technologyTable.getSelectionModel().selectFirst();
    }
    private void show(Technology technology) {
        if (technology == null) return; detailTitle.setText(technology.getName() + " " + value(technology.getVersion()));
        evidenceLabel.setText(String.join("\n", technology.getEvidence().stream().map(item -> "• " + item).toList()));
    }
    private String confidenceLabel(double score) { return score >= 90 ? "VERY HIGH" : score >= 70 ? "HIGH" : score >= 40 ? "MEDIUM" : "LOW"; }
    private ReadOnlyStringWrapper text(String value) { return new ReadOnlyStringWrapper(value == null ? "" : value); }
    private String value(String value) { return value == null || value.isBlank() ? "Unknown" : value; }
}
