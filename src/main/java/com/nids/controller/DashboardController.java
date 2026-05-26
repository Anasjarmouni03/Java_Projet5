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
import javafx.collections.transformation.FilteredList;
import javafx.fxml.FXML;
import javafx.scene.chart.*;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.stage.FileChooser;
import javafx.stage.Stage;

import java.io.File;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

public class DashboardController {

    // ── Chart ────────────────────────────────────────────────────────────────
    @FXML private LineChart<String, Number>  trafficChart;
    @FXML private CategoryAxis timeAxis;

    // ── Connections table ────────────────────────────────────────────────────
    @FXML private TableView<Connection>          connectionsTable;
    @FXML private TableColumn<Connection, String>  colSrcIp;
    @FXML private TableColumn<Connection, Integer> colSrcPort;
    @FXML private TableColumn<Connection, String>  colDstIp;
    @FXML private TableColumn<Connection, Integer> colDstPort;
    @FXML private TableColumn<Connection, String>  colProto;
    @FXML private TableColumn<Connection, Long>    colPackets;
    @FXML private TableColumn<Connection, Long>    colBytes;
    @FXML private TableColumn<Connection, Connection.ConnectionState> colState;

    // ── Packet log ───────────────────────────────────────────────────────────
    @FXML private TableView<PacketInfo>         packetLogTable;
    @FXML private TableColumn<PacketInfo,String> plTime;
    @FXML private TableColumn<PacketInfo,String> plProto;
    @FXML private TableColumn<PacketInfo,String> plSrc;
    @FXML private TableColumn<PacketInfo,String> plDst;
    @FXML private TableColumn<PacketInfo,String> plLen;
    @FXML private TableColumn<PacketInfo,String> plFlags;
    @FXML private TableColumn<PacketInfo,String> plSummary;
    @FXML private ComboBox<String>              packetProtoFilter;

    // ── Protocol distribution ────────────────────────────────────────────────
    @FXML private Label lblProtoTCP;
    @FXML private Label lblProtoUDP;
    @FXML private Label lblProtoICMP;
    @FXML private Label lblProtoARP;
    @FXML private ProgressBar pbTCP, pbUDP, pbICMP, pbARP;

    // ── Stat labels ──────────────────────────────────────────────────────────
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

    // ── Controls ─────────────────────────────────────────────────────────────
    @FXML private ComboBox<String> interfaceCombo;
    @FXML private Button btnStart, btnStartSim, btnStop;
    @FXML private VBox   rulesContainer;

    // ── Included sub-controller ───────────────────────────────────────────────
    @FXML private AlertsPanelController alertsPanelController;

    // ── Services ─────────────────────────────────────────────────────────────
    private PacketCaptureService captureService;
    private DetectionEngine      detectionEngine;
    private AlertService         alertService;
    private ReportService        reportService;
    private Statistics           statistics;
    private Stage                primaryStage;

    // ── Internal state ───────────────────────────────────────────────────────
    private final ObservableList<Connection>  connectionsList = FXCollections.observableArrayList();
    private final Map<String, Connection>     connectionMap   = new LinkedHashMap<>();

    // Packet log — bounded ring buffer
    private static final int MAX_LOG = 500;
    private final ObservableList<PacketInfo>  packetLog       = FXCollections.observableArrayList();
    private FilteredList<PacketInfo>          filteredLog;

    // Batched FX update: packets accumulate here off-thread, drained on FX thread
    private final ConcurrentLinkedQueue<PacketInfo> pendingPackets = new ConcurrentLinkedQueue<>();
    private volatile boolean fxUpdateScheduled = false;

    private final AtomicInteger ppsCounter = new AtomicInteger(0);
    private ScheduledExecutorService chartUpdater;

    private XYChart.Series<String, Number> trafficSeries;
    private XYChart.Series<String, Number> alertSeries;
    private static final int     MAX_CHART_PTS = 60;
    private static final long    CONN_TIMEOUT  = 60_000L;
    private static final DateTimeFormatter T_FMT = DateTimeFormatter.ofPattern("HH:mm:ss");
    private static final DateTimeFormatter MS_FMT= DateTimeFormatter.ofPattern("HH:mm:ss.SSS");

    private int pruneCounter = 0;

    // ── wiring (called by MainApp after FXML load) ───────────────────────────

    public void initServices(PacketCaptureService cap, DetectionEngine det,
                             AlertService al, ReportService rep, Statistics st) {
        this.captureService  = cap;
        this.detectionEngine = det;
        this.alertService    = al;
        this.reportService   = rep;
        this.statistics      = st;
    }

    public void setPrimaryStage(Stage s) { this.primaryStage = s; }

    @FXML public void initialize() { /* FXMLLoader calls this — real init in postInit */ }

    public void postInit() {
        setupChart();
        setupConnectionsTable();
        setupPacketLogTable();
        setupRulesPanel();

        alertsPanelController.setAlertService(alertService);

        captureService.setPacketConsumer(this::onPacket);
        captureService.setStatusConsumer(status -> Platform.runLater(() -> updateStatus(status)));

        detectionEngine.setAlertConsumer(alert -> {
            statistics.incrementAlerts();
            alertService.onAlert(alert);
        });
        alertService.setToastConsumer(alert -> ToastNotification.show(alert, primaryStage));

        // Populate interface combo
        List<String> ifaces = captureService.listInterfaces();
        interfaceCombo.setItems(FXCollections.observableArrayList(ifaces));
        if (!ifaces.isEmpty()) interfaceCombo.getSelectionModel().selectFirst();

        startChartUpdater();
    }

    // ── chart ─────────────────────────────────────────────────────────────────

    private void setupChart() {
        trafficSeries = new XYChart.Series<>(); trafficSeries.setName("Packets/s");
        alertSeries   = new XYChart.Series<>(); alertSeries.setName("Alerts");
        trafficChart.getData().addAll(trafficSeries, alertSeries);
        trafficChart.setAnimated(false);
        trafficChart.setCreateSymbols(false);
    }

    // ── connections table ─────────────────────────────────────────────────────

    private void setupConnectionsTable() {
        colSrcIp.setCellValueFactory(d  -> d.getValue().sourceIpProperty());
        colSrcPort.setCellValueFactory(d -> d.getValue().sourcePortProperty().asObject());
        colDstIp.setCellValueFactory(d  -> d.getValue().destinationIpProperty());
        colDstPort.setCellValueFactory(d -> d.getValue().destinationPortProperty().asObject());
        colProto.setCellValueFactory(d  -> d.getValue().protocolProperty());
        colPackets.setCellValueFactory(d -> d.getValue().packetCountProperty().asObject());
        colBytes.setCellValueFactory(d  -> d.getValue().byteCountProperty().asObject());
        colState.setCellValueFactory(d  -> d.getValue().stateProperty());

        colBytes.setCellFactory(c -> new TableCell<>() {
            @Override protected void updateItem(Long b, boolean empty) {
                super.updateItem(b, empty);
                setText((empty || b == null) ? null : NetworkUtils.formatBytes(b));
            }
        });
        colState.setCellFactory(c -> new TableCell<>() {
            @Override protected void updateItem(Connection.ConnectionState s, boolean empty) {
                super.updateItem(s, empty);
                if (empty || s == null) { setText(null); setStyle(""); return; }
                setText(s.name());
                setStyle(switch (s) {
                    case ACTIVE    -> "-fx-text-fill: #64ffda;";
                    case SUSPICIOUS-> "-fx-text-fill: #ff6b6b;";
                    case CLOSED    -> "-fx-text-fill: #8892b0;";
                });
            }
        });
        connectionsTable.setItems(connectionsList);
    }

    // ── packet log table ──────────────────────────────────────────────────────

    private void setupPacketLogTable() {
        plTime.setCellValueFactory(d -> {
            long ts = d.getValue().getTimestamp();
            String t = java.time.LocalDateTime
                .ofInstant(java.time.Instant.ofEpochMilli(ts), java.time.ZoneId.systemDefault())
                .format(MS_FMT);
            return new javafx.beans.property.SimpleStringProperty(t);
        });

        plProto.setCellValueFactory(d ->
                new javafx.beans.property.SimpleStringProperty(d.getValue().getProtocol()));
        plProto.setCellFactory(c -> new TableCell<>() {
            @Override protected void updateItem(String p, boolean empty) {
                super.updateItem(p, empty);
                if (empty || p == null) { setGraphic(null); setText(null); return; }
                Label badge = new Label(p);
                badge.getStyleClass().add("proto-" + p.toLowerCase());
                setGraphic(badge); setText(null);
            }
        });

        plSrc.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(
                d.getValue().getSourceIp() + (d.getValue().getSourcePort() > 0
                        ? ":" + d.getValue().getSourcePort() : "")));
        plDst.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(
                d.getValue().getDestinationIp() + (d.getValue().getDestinationPort() > 0
                        ? ":" + d.getValue().getDestinationPort() : "")));
        plLen.setCellValueFactory(d -> new javafx.beans.property.SimpleStringProperty(
                d.getValue().getLength() + " B"));
        plFlags.setCellValueFactory(d ->
                new javafx.beans.property.SimpleStringProperty(d.getValue().getFlags()));
        plSummary.setCellValueFactory(d ->
                new javafx.beans.property.SimpleStringProperty(d.getValue().getRawSummary()));

        // Protocol filter combo
        packetProtoFilter.setItems(FXCollections.observableArrayList(
                "ALL", "TCP", "UDP", "ICMP", "ARP"));
        packetProtoFilter.getSelectionModel().selectFirst();

        filteredLog = new FilteredList<>(packetLog, p -> true);
        packetProtoFilter.valueProperty().addListener((obs, ov, nv) ->
                filteredLog.setPredicate(p ->
                        "ALL".equals(nv) || nv == null || p.getProtocol().equals(nv)));

        packetLogTable.setItems(filteredLog);

        // Row color by protocol
        packetLogTable.setRowFactory(tv -> new TableRow<>() {
            @Override protected void updateItem(PacketInfo p, boolean empty) {
                super.updateItem(p, empty);
                if (empty || p == null) { setStyle(""); return; }
                setStyle(switch (p.getProtocol()) {
                    case "TCP"  -> "-fx-background-color: #0d1e30;";
                    case "UDP"  -> "-fx-background-color: #0d2213;";
                    case "ARP"  -> "-fx-background-color: #1e1a00;";
                    case "ICMP" -> "-fx-background-color: #1a0d1e;";
                    default     -> "";
                });
            }
        });
    }

    // ── rules panel ───────────────────────────────────────────────────────────

    private void setupRulesPanel() {
        if (detectionEngine == null) return;
        detectionEngine.getRules().forEach(rule -> {
            CheckBox cb = new CheckBox(rule.getName());
            cb.setSelected(rule.isEnabled());
            cb.setStyle("-fx-text-fill: #c9d1d9; -fx-font-size: 11;");
            cb.selectedProperty().addListener((obs, ov, nv) -> rule.setEnabled(nv));
            rulesContainer.getChildren().add(cb);
        });
    }

    // ── chart updater (1s tick) ───────────────────────────────────────────────

    private void startChartUpdater() {
        chartUpdater = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "chart-updater");
            t.setDaemon(true); return t;
        });
        chartUpdater.scheduleAtFixedRate(() -> {
            int pps = ppsCounter.getAndSet(0);
            Platform.runLater(() -> {
                String lbl = LocalTime.now().format(T_FMT);
                addChartPt(trafficSeries, lbl, pps);
                addChartPt(alertSeries, lbl, statistics.getTotalAlerts() > 0 ?
                        Math.min(pps / 15, 30) : 0);

                statistics.setPacketsPerSecond(pps);
                statistics.setActiveConnections(connectionMap.size());
                updateStatLabels();
                updateProtocolBar();

                if (captureService != null && captureService.isSimulationMode())
                    lblScenario.setText(captureService.getSimulatorScenario());
                else
                    lblScenario.setText("");
            });
        }, 1, 1, TimeUnit.SECONDS);
    }

    private void addChartPt(XYChart.Series<String, Number> s, String lbl, Number v) {
        s.getData().add(new XYChart.Data<>(lbl, v));
        if (s.getData().size() > MAX_CHART_PTS) s.getData().remove(0);
    }

    // ── packet ingestion (capture thread) ─────────────────────────────────────

    /**
     * Called from the capture thread for every packet.
     * We do NOT call Platform.runLater here per packet — instead we queue
     * the packet and schedule a single FX drain to avoid overwhelming the
     * FX thread at high capture rates (800+ pps).
     */
    private void onPacket(PacketInfo p) {
        ppsCounter.incrementAndGet();
        detectionEngine.submit(p);
        pendingPackets.offer(p);

        // Only schedule one drain at a time
        if (!fxUpdateScheduled) {
            fxUpdateScheduled = true;
            Platform.runLater(this::drainPendingPackets);
        }
    }

    /**
     * Runs on the FX thread. Drains ALL queued packets in one pass.
     * This means even if 500 packets arrive between FX frames, only one
     * Platform.runLater() was called.
     */
    private void drainPendingPackets() {
        fxUpdateScheduled = false;
        PacketInfo p;
        List<PacketInfo> newPackets = new ArrayList<>();
        while ((p = pendingPackets.poll()) != null) {
            updateConnectionsTable(p);
            newPackets.add(p);
            if (++pruneCounter % 200 == 0) pruneConnections();
        }
        if (!newPackets.isEmpty()) {
            // Prepend to log (newest first), then trim
            packetLog.addAll(0, newPackets.subList(0,
                    Math.min(newPackets.size(), MAX_LOG)));
            if (packetLog.size() > MAX_LOG)
                packetLog.remove(MAX_LOG, packetLog.size());
        }
    }

    private void updateConnectionsTable(PacketInfo p) {
        String id = p.getSourceIp() + ":" + p.getSourcePort() + "->"
                  + p.getDestinationIp() + ":" + p.getDestinationPort();
        Connection c = connectionMap.get(id);
        if (c != null) {
            c.update(p.getLength());
        } else {
            Connection nc = new Connection(p.getSourceIp(), p.getSourcePort(),
                    p.getDestinationIp(), p.getDestinationPort(), p.getProtocol());
            nc.update(p.getLength());
            connectionMap.put(id, nc);
            connectionsList.add(nc);
            if (connectionsList.size() > 1000) {
                Connection old = connectionsList.remove(0);
                connectionMap.remove(old.getConnectionId());
            }
        }
    }

    private void pruneConnections() {
        long now = System.currentTimeMillis();
        connectionsList.removeIf(c -> {
            if (c.isExpired(now, CONN_TIMEOUT)) {
                connectionMap.remove(c.getConnectionId()); return true;
            }
            return false;
        });
    }

    // ── stat / protocol updates ───────────────────────────────────────────────

    private void updateStatLabels() {
        long pkt   = statistics.getTotalPackets();
        long bytes = statistics.getTotalBytes();
        int  alert = statistics.getTotalAlerts();
        int  pps   = statistics.getPacketsPerSecond();
        int  conns = statistics.getActiveConnections();

        lblTotalPackets.setText(String.format("%,d", pkt));
        lblTotalBytes.setText(NetworkUtils.formatBytes(bytes));
        lblPPS.setText(pps + " p/s");
        lblAlertStat.setText(String.valueOf(alert));
        lblActiveConn.setText(String.valueOf(conns));
        lblPacketCount.setText(String.format("Packets: %,d", pkt));
        lblByteCount.setText("Bytes: " + NetworkUtils.formatBytes(bytes));
        lblAlertCount.setText("Alerts: " + alert);
    }

    private void updateProtocolBar() {
        long total = statistics.getTotalPackets();
        if (total == 0) return;
        long tcp  = statistics.getTcpPackets();
        long udp  = statistics.getUdpPackets();
        long icmp = statistics.getIcmpPackets();
        long arp  = statistics.getArpPackets();

        lblProtoTCP .setText(String.format("TCP %d%%",  tcp  * 100 / total));
        lblProtoUDP .setText(String.format("UDP %d%%",  udp  * 100 / total));
        lblProtoICMP.setText(String.format("ICMP %d%%", icmp * 100 / total));
        lblProtoARP .setText(String.format("ARP %d%%",  arp  * 100 / total));

        pbTCP .setProgress((double) tcp  / total);
        pbUDP .setProgress((double) udp  / total);
        pbICMP.setProgress((double) icmp / total);
        pbARP .setProgress((double) arp  / total);
    }

    private void updateStatus(String status) {
        lblStatus.setText(status);
        boolean live = status.startsWith("LIVE") || status.startsWith("SIM");
        lblStatus.setStyle(live
            ? "-fx-background-color:#238636;-fx-text-fill:white;-fx-background-radius:4;-fx-padding:3 8;-fx-font-weight:bold;"
            : "-fx-background-color:#30363d;-fx-text-fill:#8892b0;-fx-background-radius:4;-fx-padding:3 8;");
    }

    // ── button handlers ───────────────────────────────────────────────────────

    @FXML private void onBtnStart() {
        String sel = interfaceCombo.getValue();
        if (sel == null || sel.isBlank()) { showAlert("No Interface", "Select a network interface."); return; }
        String iface = sel.contains("[") ? sel.substring(0, sel.indexOf("  [")).trim() : sel;
        setCapturing(true);
        captureService.start(iface);
    }

    @FXML private void onBtnStartSim() {
        setCapturing(true);
        captureService.startSimulation();
    }

    @FXML private void onBtnStop() {
        captureService.stop();
        setCapturing(false);
        updateStatus("STOPPED");
        lblScenario.setText("");
    }

    @FXML private void onBtnResetRules() {
        detectionEngine.resetAll();
        packetLog.clear();
        pendingPackets.clear();
    }

    @FXML private void onBtnExportCsv() {
        FileChooser fc = buildChooser("Save CSV Report", "CSV Files", "*.csv", "nids-report.csv");
        File f = fc.showSaveDialog(primaryStage);
        if (f != null) { try { reportService.exportCsv(f);  showInfo("Done", "CSV saved:\n" + f); }
                         catch (Exception e) { showAlert("Export failed", e.getMessage()); } }
    }

    @FXML private void onBtnExportHtml() {
        FileChooser fc = buildChooser("Save HTML Report", "HTML Files", "*.html", "nids-report.html");
        File f = fc.showSaveDialog(primaryStage);
        if (f != null) { try { reportService.exportHtml(f); showInfo("Done", "HTML saved:\n" + f); }
                         catch (Exception e) { showAlert("Export failed", e.getMessage()); } }
    }

    @FXML private void onBtnClearAlerts() {
        alertService.clearAll();
        statistics.reset();
        connectionsList.clear();
        connectionMap.clear();
        packetLog.clear();
        pendingPackets.clear();
    }

    // ── helpers ───────────────────────────────────────────────────────────────

    private void setCapturing(boolean on) {
        btnStart.setDisable(on); btnStartSim.setDisable(on);
        btnStop.setDisable(!on); interfaceCombo.setDisable(on);
    }

    private FileChooser buildChooser(String title, String desc, String ext, String init) {
        FileChooser fc = new FileChooser();
        fc.setTitle(title);
        fc.getExtensionFilters().add(new FileChooser.ExtensionFilter(desc, ext));
        fc.setInitialFileName(init);
        return fc;
    }

    private void showAlert(String title, String msg) {
        new javafx.scene.control.Alert(javafx.scene.control.Alert.AlertType.WARNING,
                msg, ButtonType.OK).showAndWait();
    }
    private void showInfo(String title, String msg) {
        new javafx.scene.control.Alert(javafx.scene.control.Alert.AlertType.INFORMATION,
                msg, ButtonType.OK).showAndWait();
    }

    public void shutdown() {
        captureService.stop();
        detectionEngine.shutdown();
        if (chartUpdater != null) chartUpdater.shutdownNow();
    }
}
