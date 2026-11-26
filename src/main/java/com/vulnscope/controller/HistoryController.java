package com.vulnscope.controller;

import com.vulnscope.model.ScanResult;
import com.vulnscope.service.HistoryService;
import com.vulnscope.util.TimeUtil;
import java.io.IOException;
import java.util.Locale;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.fxml.FXML;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;

/** Manages history listing, reopening, refresh, and confirmed deletion of saved scans. */
public class HistoryController {
    private static final Logger LOGGER = Logger.getLogger(HistoryController.class.getName());
    @FXML private TableView<ScanResult> historyTable;
    @FXML private TextField searchField;
    @FXML private Button deleteButton;
    @FXML private Button openButton;
    @FXML private TableColumn<ScanResult, String> targetColumn;
    @FXML private TableColumn<ScanResult, String> dateColumn;
    @FXML private TableColumn<ScanResult, String> httpColumn;
    @FXML private TableColumn<ScanResult, String> technologyColumn;
    @FXML private TableColumn<ScanResult, String> findingColumn;
    @FXML private TableColumn<ScanResult, String> statusColumn;
    private final HistoryService historyService;
    private final Consumer<ScanResult> openResultAction;
    private final Runnable onHistoryChanged;
    private ObservableList<ScanResult> masterList;
    private FilteredList<ScanResult> filteredList;

    /** Creates the page with persistence access and a shell-owned open-result callback. */
    public HistoryController(HistoryService historyService, Consumer<ScanResult> openResultAction) {
        this(historyService, openResultAction, null);
    }

    public HistoryController(HistoryService historyService, Consumer<ScanResult> openResultAction, Runnable onHistoryChanged) {
        this.historyService = historyService;
        this.openResultAction = openResultAction;
        this.onHistoryChanged = onHistoryChanged;
    }

    @FXML
    private void initialize() {
        targetColumn.setCellValueFactory(d -> new ReadOnlyStringWrapper(d.getValue().getTarget().getUrl()));
        dateColumn.setCellValueFactory(d -> new ReadOnlyStringWrapper(TimeUtil.format(d.getValue().getTimestamp())));
        httpColumn.setCellValueFactory(d -> new ReadOnlyStringWrapper(d.getValue().getHttpStatus() == 0 ? "—" : String.valueOf(d.getValue().getHttpStatus())));
        technologyColumn.setCellValueFactory(d -> new ReadOnlyStringWrapper(String.valueOf(d.getValue().getTechnologies().size())));
        findingColumn.setCellValueFactory(d -> new ReadOnlyStringWrapper(String.valueOf(
                d.getValue().getFindings().isEmpty() ? d.getValue().getVulnerabilities().size() : d.getValue().getFindings().size())));
        statusColumn.setCellValueFactory(d -> new ReadOnlyStringWrapper(String.valueOf(d.getValue().getStatus())));
        statusColumn.setCellFactory(column -> statusCell());

        masterList = FXCollections.observableArrayList();
        filteredList = new FilteredList<>(masterList);
        historyTable.setItems(filteredList);
        searchField.textProperty().addListener((o, p, n) -> applyFilter(n));
        historyTable.setOnMouseClicked(event -> { if (event.getClickCount() == 2) openSelected(); });
        deleteButton.disableProperty().bind(historyTable.getSelectionModel().selectedItemProperty().isNull());
        openButton.disableProperty().bind(historyTable.getSelectionModel().selectedItemProperty().isNull());
        refresh();
    }

    @FXML private void refresh() {
        UiTaskRunner.run("vulnscope-history-refresh", historyService::load, scans -> {
            masterList.setAll(scans);
            if (!filteredList.isEmpty() && historyTable.getSelectionModel().getSelectedItem() == null) {
                historyTable.getSelectionModel().selectFirst();
            }
        }, ex -> LOGGER.log(Level.WARNING, "Unable to load scan history", ex));
    }

    @FXML private void openSelected() {
        if (historyTable.getSelectionModel().getSelectedItem() != null) {
            openResultAction.accept(historyTable.getSelectionModel().getSelectedItem());
        }
    }

    @FXML
    private void deleteSelected() {
        ScanResult selected = historyTable.getSelectionModel().getSelectedItem();
        if (selected == null) return;
        Alert confirmation = new Alert(Alert.AlertType.CONFIRMATION);
        confirmation.setTitle("VulnScope");
        confirmation.setHeaderText("Delete this scan result?");
        confirmation.setContentText(selected.getTarget().getUrl() + "\nThis removes the entry from local scan history.");
        Optional<ButtonType> choice = confirmation.showAndWait();
        if (choice.isEmpty() || choice.get() != ButtonType.OK) return;
        UiTaskRunner.run("vulnscope-history-delete", () -> historyService.deleteById(selected.getId()), deleted -> {
            if (Boolean.TRUE.equals(deleted)) {
                masterList.remove(selected);
                if (onHistoryChanged != null) onHistoryChanged.run();
            }
        }, ex -> {
            LOGGER.log(Level.WARNING, "Unable to delete scan history entry", ex);
            Alert error = new Alert(Alert.AlertType.ERROR);
            error.setTitle("VulnScope");
            error.setHeaderText("Scan result not deleted");
            error.setContentText("The local history file could not be updated.");
            error.showAndWait();
        });
    }

    private void applyFilter(String query) {
        String needle = query == null ? "" : query.trim().toLowerCase(Locale.ROOT);
        filteredList.setPredicate(scan -> needle.isBlank()
                || (scan.getTarget().getUrl() + " " + TimeUtil.format(scan.getTimestamp()) + " " + scan.getStatus())
                .toLowerCase(Locale.ROOT).contains(needle));
    }

    private TableCell<ScanResult, String> statusCell() {
        return new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                getStyleClass().removeAll("status-complete", "status-cancelled", "status-failed");
                if (empty || item == null) {
                    setText(null);
                    return;
                }
                setText(item);
                switch (item) {
                    case "COMPLETE" -> getStyleClass().add("status-complete");
                    case "COMPLETE_WITH_WARNINGS", "CANCELLED" -> getStyleClass().add("status-cancelled");
                    case "FAILED" -> getStyleClass().add("status-failed");
                    default -> { }
                }
            }
        };
    }
}
