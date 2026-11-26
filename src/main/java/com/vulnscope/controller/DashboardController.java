package com.vulnscope.controller;

import com.vulnscope.model.ScanResult;
import com.vulnscope.model.Severity;
import com.vulnscope.service.DashboardAnalyticsService;
import com.vulnscope.service.HistoryService;
import com.vulnscope.util.TimeUtil;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.fxml.FXML;
import javafx.scene.Node;
import javafx.scene.chart.AreaChart;
import javafx.scene.chart.BarChart;
import javafx.scene.chart.LineChart;
import javafx.scene.chart.PieChart;
import javafx.scene.chart.XYChart;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.ToggleButton;
import javafx.scene.control.ToggleGroup;
import javafx.scene.control.Tooltip;
import javafx.scene.shape.Circle;

/** Projects persisted history into dashboard KPIs, charts, and the recent-scans table. */
public class DashboardController {
    private static final DateTimeFormatter AXIS_DATE = DateTimeFormatter.ofPattern("MM-dd");
    private static final Map<Severity, String> SEVERITY_COLORS = Map.of(
            Severity.CRITICAL, "#f47287",
            Severity.HIGH, "#f09560",
            Severity.MEDIUM, "#e3be68",
            Severity.LOW, "#5eead4",
            Severity.INFO, "#91a4b5"
    );

    @FXML private Label totalScansLabel;
    @FXML private Label technologiesLabel;
    @FXML private Label findingsLabel;
    @FXML private Label criticalLabel;
    @FXML private Button openButton;
    @FXML private TableView<ScanResult> recentTable;
    @FXML private TableColumn<ScanResult, String> recentTargetColumn;
    @FXML private TableColumn<ScanResult, String> recentDateColumn;
    @FXML private TableColumn<ScanResult, String> recentTechColumn;
    @FXML private TableColumn<ScanResult, String> recentFindingsColumn;
    @FXML private TableColumn<ScanResult, String> recentCriticalColumn;
    @FXML private TableColumn<ScanResult, String> recentStatusColumn;

    @FXML private ToggleButton range7Button;
    @FXML private ToggleButton range30Button;
    @FXML private LineChart<String, Number> scanActivityChart;
    @FXML private Label scanActivityEmptyLabel;
    @FXML private PieChart severityDonutChart;
    @FXML private Circle donutHole;
    @FXML private Label donutTotalLabel;
    @FXML private Label severityEmptyLabel;
    @FXML private AreaChart<String, Number> vulnerabilityTrendChart;
    @FXML private Label trendEmptyLabel;
    @FXML private BarChart<Number, String> technologyChart;
    @FXML private Label techEmptyLabel;

    private final HistoryService historyService;
    private final DashboardAnalyticsService analytics = new DashboardAnalyticsService();
    private final Runnable newScanAction;
    private final Consumer<ScanResult> openResultAction;
    private List<ScanResult> loadedScans = List.of();
    private final boolean preloadSupplied;

    /** Supplies history access and navigation callbacks without coupling this page to the shell. */
    public DashboardController(HistoryService historyService, Runnable newScanAction, Consumer<ScanResult> openResultAction) {
        this(historyService, null, newScanAction, openResultAction);
    }

    public DashboardController(HistoryService historyService, List<ScanResult> preloadedScans,
                               Runnable newScanAction, Consumer<ScanResult> openResultAction) {
        this.historyService = historyService;
        this.preloadSupplied = preloadedScans != null;
        this.loadedScans = preloadedScans == null ? List.of() : List.copyOf(preloadedScans);
        this.newScanAction = newScanAction;
        this.openResultAction = openResultAction;
    }

    @FXML
    private void initialize() {
        recentTargetColumn.setCellValueFactory(data -> new ReadOnlyStringWrapper(data.getValue().getTarget().getUrl()));
        recentDateColumn.setCellValueFactory(data -> new ReadOnlyStringWrapper(TimeUtil.format(data.getValue().getTimestamp())));
        recentTechColumn.setCellValueFactory(data -> new ReadOnlyStringWrapper(String.valueOf(data.getValue().getTechnologies().size())));
        recentFindingsColumn.setCellValueFactory(data -> new ReadOnlyStringWrapper(String.valueOf(findingCount(data.getValue()))));
        recentCriticalColumn.setCellValueFactory(data -> new ReadOnlyStringWrapper(String.valueOf(criticalCount(data.getValue()))));
        recentCriticalColumn.setCellFactory(column -> criticalCell());
        recentStatusColumn.setCellValueFactory(data -> new ReadOnlyStringWrapper(data.getValue().getStatus().toString()));
        recentStatusColumn.setCellFactory(column -> statusCell());

        openButton.disableProperty().bind(recentTable.getSelectionModel().selectedItemProperty().isNull());
        recentTable.setOnMouseClicked(event -> {
            if (event.getClickCount() == 2 && recentTable.getSelectionModel().getSelectedItem() != null) {
                openResultAction.accept(recentTable.getSelectionModel().getSelectedItem());
            }
        });

        ToggleGroup rangeGroup = new ToggleGroup();
        range7Button.setToggleGroup(rangeGroup);
        range30Button.setToggleGroup(rangeGroup);
        rangeGroup.selectedToggleProperty().addListener((obs, oldToggle, newToggle) -> {
            if (newToggle == null) {
                oldToggle.setSelected(true);
                return;
            }
            renderTimeSeriesCharts(newToggle == range30Button ? 30 : 7);
        });

        applyLoadedScans(loadedScans);
        if (!preloadSupplied) {
            UiTaskRunner.run("vulnscope-dashboard-load", historyService::load,
                    scans -> applyLoadedScans(scans == null ? List.of() : scans),
                    ex -> { });
        }
    }

    private void applyLoadedScans(List<ScanResult> scans) {
        loadedScans = scans == null ? List.of() : List.copyOf(scans);
        totalScansLabel.setText(String.valueOf(loadedScans.size()));
        technologiesLabel.setText(String.valueOf(loadedScans.stream().mapToInt(s -> s.getTechnologies().size()).sum()));
        findingsLabel.setText(String.valueOf(loadedScans.stream().mapToInt(this::findingCount).sum()));
        criticalLabel.setText(String.valueOf(loadedScans.stream().mapToLong(this::criticalCount).sum()));
        recentTable.setItems(FXCollections.observableArrayList(loadedScans.stream().limit(10).toList()));
        if (!recentTable.getItems().isEmpty()) {
            recentTable.getSelectionModel().selectFirst();
        }
        renderTimeSeriesCharts(range30Button.isSelected() ? 30 : 7);
        renderSeverityDonut();
        renderTechnologyBarChart();
    }

    private void renderTimeSeriesCharts(int days) {
        LocalDate today = LocalDate.now();
        boolean hasScans = !loadedScans.isEmpty();

        scanActivityChart.getData().clear();
        toggleEmpty(scanActivityChart, scanActivityEmptyLabel, !hasScans);
        if (hasScans) {
            XYChart.Series<String, Number> activitySeries = new XYChart.Series<>();
            for (DashboardAnalyticsService.DailyCount dc : analytics.scanActivity(loadedScans, days, today)) {
                XYChart.Data<String, Number> point = new XYChart.Data<>(dc.date().format(AXIS_DATE), dc.count());
                activitySeries.getData().add(point);
            }
            scanActivityChart.getData().add(activitySeries);
            installTooltips(activitySeries, "scans");
        }

        vulnerabilityTrendChart.getData().clear();
        toggleEmpty(vulnerabilityTrendChart, trendEmptyLabel, !hasScans);
        if (hasScans) {
            XYChart.Series<String, Number> trendSeries = new XYChart.Series<>();
            for (DashboardAnalyticsService.DailyCount dc : analytics.vulnerabilityTrend(loadedScans, days, today)) {
                XYChart.Data<String, Number> point = new XYChart.Data<>(dc.date().format(AXIS_DATE), dc.count());
                trendSeries.getData().add(point);
            }
            vulnerabilityTrendChart.getData().add(trendSeries);
            installTooltips(trendSeries, "new unique findings");
        }
    }

    private void renderSeverityDonut() {
        DashboardAnalyticsService.SeverityBreakdown breakdown = analytics.severityDistribution(loadedScans);
        boolean empty = breakdown.total() == 0;
        severityDonutChart.getData().clear();
        toggleEmpty(severityDonutChart, severityEmptyLabel, empty);
        donutHole.setVisible(!empty);
        donutTotalLabel.setVisible(!empty);
        if (empty) return;

        donutTotalLabel.setText(String.valueOf(breakdown.total()));
        for (Severity severity : List.of(Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)) {
            int count = breakdown.count(severity);
            if (count == 0) continue;
            double pct = breakdown.percentage(severity);
            String label = String.format("%s: %d (%.0f%%)", severity, count, pct);
            PieChart.Data slice = new PieChart.Data(label, count);
            severityDonutChart.getData().add(slice);
            String color = SEVERITY_COLORS.getOrDefault(severity, "#91a4b5");
            if (slice.getNode() != null) {
                slice.getNode().setStyle("-fx-pie-color: " + color + ";");
                Tooltip.install(slice.getNode(), new Tooltip(String.format("%s: %d (%.1f%%)", severity, count, pct)));
            }
        }
    }

    private void renderTechnologyBarChart() {
        List<DashboardAnalyticsService.TechnologyCount> top = analytics.topTechnologies(loadedScans, 6);
        boolean empty = top.isEmpty();
        technologyChart.getData().clear();
        toggleEmpty(technologyChart, techEmptyLabel, empty);
        if (empty) return;

        XYChart.Series<Number, String> series = new XYChart.Series<>();
        for (int i = top.size() - 1; i >= 0; i--) {
            DashboardAnalyticsService.TechnologyCount tc = top.get(i);
            series.getData().add(new XYChart.Data<>(tc.assessmentCount(), tc.name()));
        }
        technologyChart.getData().add(series);
        for (XYChart.Data<Number, String> item : series.getData()) {
            if (item.getNode() != null) {
                Tooltip.install(item.getNode(), new Tooltip(item.getYValue() + ": " + item.getXValue() + " assessment(s)"));
            }
        }
    }

    private void installTooltips(XYChart.Series<String, Number> series, String unit) {
        for (XYChart.Data<String, Number> point : series.getData()) {
            if (point.getNode() != null) {
                Tooltip.install(point.getNode(), new Tooltip(point.getXValue() + ": " + point.getYValue() + " " + unit));
            }
        }
    }

    private void toggleEmpty(Node chart, Label emptyLabel, boolean isEmpty) {
        chart.setVisible(!isEmpty);
        chart.setManaged(!isEmpty);
        emptyLabel.setVisible(isEmpty);
        emptyLabel.setManaged(isEmpty);
    }

    @FXML private void startNewScan() { newScanAction.run(); }

    @FXML private void openSelected() {
        ScanResult selected = recentTable.getSelectionModel().getSelectedItem();
        if (selected != null) openResultAction.accept(selected);
    }

    private int findingCount(ScanResult result) {
        return result.getFindings().isEmpty() ? result.getVulnerabilities().size() : result.getFindings().size();
    }

    private long criticalCount(ScanResult result) {
        return result.getFindings().isEmpty()
                ? result.getVulnerabilities().stream().filter(v -> v.getSeverity() == Severity.CRITICAL).count()
                : result.getFindings().stream().filter(f -> f.getSeverity() == Severity.CRITICAL).count();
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

    private TableCell<ScanResult, String> criticalCell() {
        return new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                getStyleClass().remove("severity-critical");
                if (empty || item == null) {
                    setText(null);
                    return;
                }
                setText(item);
                if (!"0".equals(item)) {
                    getStyleClass().add("severity-critical");
                }
            }
        };
    }
}
