package com.nids.controller;

import com.nids.model.Alert;
import com.nids.model.Connection;
import com.nids.model.PacketInfo;
import com.nids.model.Statistics;
import com.nids.service.AlertService;
import com.nids.service.DetectionEngine;
import com.nids.service.PacketCaptureService;
import com.nids.service.ReportService;
import com.nids.util.NetworkUtils;
import com.nids.util.ToastNotification;
import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.fxml.FXML;
import javafx.scene.chart.*;
import javafx.scene.control.*;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.stage.FileChooser;
import javafx.stage.Stage;

import java.io.File;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

public class DashboardController {

    // --- FXML Chart ---
    @FXML private LineChart<String, Number> trafficChart;
    @FXML private CategoryAxis timeAxis;
    @FXML private NumberAxis packetAxis;

    // --- FXML Connections Table ---
    @FXML private TableView<Connection> connectionsTable;
    @FXML private TableColumn<Connection, String>  colSrcIp;
    @FXML private TableColumn<Connection, Integer> colSrcPort;
    @FXML private TableColumn<Connection, String>  colDstIp;
    @FXML private TableColumn<Connection, Integer> colDstPort;
    @FXML private TableColumn<Connection, String>  colProto;
    @FXML private TableColumn<Connection, Long>    colPackets;
    @FXML private TableColumn<Connection, Long>    colBytes;
    @FXML private TableColumn<Connection, Connection.ConnectionState> colState;

    // --- FXML Stat Labels ---
    @FXML private Label lblTotalPackets;
    @FXML private Label lblTotalBytes;
    @FXML private Label lblPPS;
    @FXML private Label lblAlertStat;
    @FXML private Label lblActiveConn;
    @FXML private Label lblPacketCount;
    @FXML private Label lblByteCount;
    @FXML private Label lblAlertCount;
    @FXML private Label lblStatus;
    @FXML private Label lblScenario;

    // --- FXML Controls ---
    @FXML private ComboBox<String> interfaceCombo;
    @FXML private Button btnStart;
    @FXML private Button btnStartSim;
    @FXML private Button btnStop;
    @FXML private VBox rulesContainer;

    // --- Included sub-controller ---
    @FXML private AlertsPanelController alertsPanelController;

    // --- Services ---
    private PacketCaptureService captureService;
    private DetectionEngine detectionEngine;
    private AlertService alertService;
    private ReportService reportService;
    private Statistics statistics;
    private Stage primaryStage;

    // --- State ---
    private final ObservableList<Connection> connectionsList = FXCollections.observableArrayList();
    private final Map<String, Connection> connectionMap = new HashMap<>();
    private final AtomicInteger ppsCounter = new AtomicInteger(0);
    private ScheduledExecutorService chartUpdater;
    private int packetProcessCount = 0;

    private XYChart.Series<String, Number> trafficSeries;
    private XYChart.Series<String, Number> alertSeries;
    private static final int MAX_CHART_POINTS = 60;
    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss");
    private static final long CONNECTION_TIMEOUT_MS = 60_000;

    public void initServices(PacketCaptureService capture, DetectionEngine detection,
                             AlertService alert, ReportService report, Statistics stats) {
        this.captureService = capture;
        this.detectionEngine = detection;
        this.alertService = alert;
        this.reportService = report;
        this.statistics = stats;
    }

    public void setPrimaryStage(Stage stage) {
        this.primaryStage = stage;
    }

    @FXML
    public void initialize() {}

    public void postInit() {
        setupChart();
        setupConnectionsTable();
        setupRulesPanel();
        setupStatBindings();

        alertsPanelController.setAlertService(alertService);

        captureService.setPacketConsumer(this::onPacket);
        captureService.setStatusConsumer(status -> Platform.runLater(() -> updateStatus(status)));

        detectionEngine.setAlertConsumer(alert -> {
            statistics.incrementAlerts();
            alertService.onAlert(alert);
        });

        alertService.setToastConsumer(alert -> ToastNotification.show(alert, primaryStage));

        List<String> ifaces = captureService.listInterfaces();
        interfaceCombo.setItems(FXCollections.observableArrayList(ifaces));
        if (!ifaces.isEmpty()) interfaceCombo.getSelectionModel().selectFirst();

        startChartUpdater();
    }

    private void setupChart() {
        trafficSeries = new XYChart.Series<>();
        trafficSeries.setName("Packets/s");
        alertSeries = new XYChart.Series<>();
        alertSeries.setName("Alerts");
        trafficChart.getData().addAll(trafficSeries, alertSeries);
        trafficChart.setAnimated(false);
        trafficChart.setCreateSymbols(false);
    }

    private void setupConnectionsTable() {
        colSrcIp.setCellValueFactory(d -> d.getValue().sourceIpProperty());
        colSrcPort.setCellValueFactory(d -> d.getValue().sourcePortProperty().asObject());
        colDstIp.setCellValueFactory(d -> d.getValue().destinationIpProperty());
        colDstPort.setCellValueFactory(d -> d.getValue().destinationPortProperty().asObject());
        colProto.setCellValueFactory(d -> d.getValue().protocolProperty());
        colPackets.setCellValueFactory(d -> d.getValue().packetCountProperty().asObject());
        colBytes.setCellValueFactory(d -> d.getValue().byteCountProperty().asObject());
        colState.setCellValueFactory(d -> d.getValue().stateProperty());

        colState.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(Connection.ConnectionState s, boolean empty) {
                super.updateItem(s, empty);
                if (empty || s == null) { setText(null); setStyle(""); return; }
                setText(s.name());
                setStyle(switch (s) {
                    case ACTIVE -> "-fx-text-fill: #64ffda;";
                    case SUSPICIOUS -> "-fx-text-fill: #ff6b6b;";
                    case CLOSED -> "-fx-text-fill: #8892b0;";
                });
            }
        });

        colBytes.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(Long b, boolean empty) {
                super.updateItem(b, empty);
                setText((empty || b == null) ? null : NetworkUtils.formatBytes(b));
            }
        });

        connectionsTable.setItems(connectionsList);
    }

    private void setupRulesPanel() {
        if (detectionEngine == null) return;
        detectionEngine.getRules().forEach(rule -> {
            CheckBox cb = new CheckBox(rule.getName());
            cb.setSelected(rule.isEnabled());
            cb.setStyle("-fx-text-fill: #c9d1d9; -fx-font-size: 12;");
            cb.selectedProperty().addListener((obs, ov, nv) -> rule.setEnabled(nv));
            rulesContainer.getChildren().add(cb);
        });
    }

    private void setupStatBindings() {
        // Bindings are updated manually in chart updater for thread safety
    }

    private void startChartUpdater() {
        chartUpdater = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "chart-updater");
            t.setDaemon(true);
            return t;
        });
        chartUpdater.scheduleAtFixedRate(() -> {
            int pps = ppsCounter.getAndSet(0);
            int alertCount = statistics.getTotalAlerts();
            String timeLabel = LocalTime.now().format(TIME_FMT);

            Platform.runLater(() -> {
                addChartPoint(trafficSeries, timeLabel, pps);
                addChartPoint(alertSeries, timeLabel, alertCount > 0 ? Math.min(pps / 10 + 1, 20) : 0);
                statistics.setPacketsPerSecond(pps);
                statistics.setActiveConnections(connectionMap.size());

                updateStatLabels();

                if (captureService.isSimulationMode()) {
                    lblScenario.setText(captureService.getSimulatorScenario());
                } else {
                    lblScenario.setText("");
                }
            });
        }, 1, 1, TimeUnit.SECONDS);
    }

    private void addChartPoint(XYChart.Series<String, Number> series, String label, Number value) {
        series.getData().add(new XYChart.Data<>(label, value));
        if (series.getData().size() > MAX_CHART_POINTS) {
            series.getData().remove(0);
        }
    }

    private void updateStatLabels() {
        long packets = statistics.getTotalPackets();
        long bytes = statistics.getTotalBytes();
        int alerts = statistics.getTotalAlerts();
        int pps = statistics.getPacketsPerSecond();
        int conns = statistics.getActiveConnections();

        lblTotalPackets.setText(String.format("%,d", packets));
        lblTotalBytes.setText(NetworkUtils.formatBytes(bytes));
        lblPPS.setText(pps + " p/s");
        lblAlertStat.setText(String.valueOf(alerts));
        lblActiveConn.setText(String.valueOf(conns));
        lblPacketCount.setText(String.format("Packets: %,d", packets));
        lblByteCount.setText("Bytes: " + NetworkUtils.formatBytes(bytes));
        lblAlertCount.setText("Alerts: " + alerts);
    }

    private void updateStatus(String status) {
        lblStatus.setText(status);
        boolean isLive = status.startsWith("LIVE") || status.startsWith("SIMULATION");
        lblStatus.setStyle(isLive
                ? "-fx-background-color: #238636; -fx-text-fill: white; -fx-background-radius: 4; -fx-padding: 3 8;"
                : "-fx-background-color: #30363d; -fx-text-fill: #8892b0; -fx-background-radius: 4; -fx-padding: 3 8;");
    }

    private void onPacket(PacketInfo p) {
        ppsCounter.incrementAndGet();
        detectionEngine.submit(p);

        Platform.runLater(() -> {
            updateConnectionsTable(p);
            packetProcessCount++;
            if (packetProcessCount % 100 == 0) {
                pruneConnections();
            }
        });
    }

    private void updateConnectionsTable(PacketInfo p) {
        String id = p.getSourceIp() + ":" + p.getSourcePort() + "->" +
                    p.getDestinationIp() + ":" + p.getDestinationPort();
        Connection conn = connectionMap.get(id);
        if (conn != null) {
            conn.update(p.getLength());
        } else {
            Connection newConn = new Connection(p.getSourceIp(), p.getSourcePort(),
                    p.getDestinationIp(), p.getDestinationPort(), p.getProtocol());
            newConn.update(p.getLength());
            connectionMap.put(id, newConn);
            connectionsList.add(newConn);
            if (connectionsList.size() > 1000) {
                Connection removed = connectionsList.remove(0);
                connectionMap.remove(removed.getConnectionId());
            }
        }
    }

    private void pruneConnections() {
        long now = System.currentTimeMillis();
        connectionsList.removeIf(conn -> {
            if (conn.isExpired(now, CONNECTION_TIMEOUT_MS)) {
                connectionMap.remove(conn.getConnectionId());
                return true;
            }
            return false;
        });
    }

    @FXML
    private void onBtnStart() {
        String selected = interfaceCombo.getValue();
        if (selected == null || selected.isBlank()) {
            showAlert("No Interface", "Please select a network interface.");
            return;
        }
        String ifaceName = selected.contains("[") ? selected.substring(0, selected.indexOf("  [")).trim() : selected;
        setCapturing(true);
        captureService.start(ifaceName);
    }

    @FXML
    private void onBtnStartSim() {
        setCapturing(true);
        captureService.startSimulation();
    }

    @FXML
    private void onBtnStop() {
        captureService.stop();
        setCapturing(false);
        updateStatus("STOPPED");
        lblScenario.setText("");
    }

    @FXML
    private void onBtnResetRules() {
        detectionEngine.resetAll();
        updateStatLabels();
    }

    @FXML
    private void onBtnExportCsv() {
        FileChooser fc = new FileChooser();
        fc.setTitle("Save CSV Report");
        fc.getExtensionFilters().add(new FileChooser.ExtensionFilter("CSV Files", "*.csv"));
        fc.setInitialFileName("nids-report.csv");
        File file = fc.showSaveDialog(primaryStage);
        if (file != null) {
            try {
                reportService.exportCsv(file);
                showInfo("Export Complete", "CSV report saved to:\n" + file.getAbsolutePath());
            } catch (Exception e) {
                showAlert("Export Failed", e.getMessage());
            }
        }
    }

    @FXML
    private void onBtnExportHtml() {
        FileChooser fc = new FileChooser();
        fc.setTitle("Save HTML Report");
        fc.getExtensionFilters().add(new FileChooser.ExtensionFilter("HTML Files", "*.html"));
        fc.setInitialFileName("nids-report.html");
        File file = fc.showSaveDialog(primaryStage);
        if (file != null) {
            try {
                reportService.exportHtml(file);
                showInfo("Export Complete", "HTML report saved to:\n" + file.getAbsolutePath());
            } catch (Exception e) {
                showAlert("Export Failed", e.getMessage());
            }
        }
    }

    @FXML
    private void onBtnClearAlerts() {
        alertService.clearAll();
        statistics.reset();
        connectionsList.clear();
        connectionMap.clear();
        updateStatLabels();
    }

    private void setCapturing(boolean capturing) {
        btnStart.setDisable(capturing);
        btnStartSim.setDisable(capturing);
        btnStop.setDisable(!capturing);
        interfaceCombo.setDisable(capturing);
    }

    private void showAlert(String title, String message) {
        javafx.scene.control.Alert dialog = new javafx.scene.control.Alert(
                javafx.scene.control.Alert.AlertType.WARNING);
        dialog.setTitle(title);
        dialog.setHeaderText(null);
        dialog.setContentText(message);
        dialog.showAndWait();
    }

    private void showInfo(String title, String message) {
        javafx.scene.control.Alert dialog = new javafx.scene.control.Alert(
                javafx.scene.control.Alert.AlertType.INFORMATION);
        dialog.setTitle(title);
        dialog.setHeaderText(null);
        dialog.setContentText(message);
        dialog.showAndWait();
    }

    public void shutdown() {
        captureService.stop();
        detectionEngine.shutdown();
        if (chartUpdater != null) chartUpdater.shutdownNow();
    }
}
