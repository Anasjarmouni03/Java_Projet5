package com.nids.controller;

import com.nids.model.Alert;
import com.nids.service.AlertService;
import javafx.beans.binding.Bindings;
import javafx.collections.FXCollections;
import javafx.collections.transformation.FilteredList;
import javafx.collections.transformation.SortedList;
import javafx.fxml.FXML;
import javafx.scene.control.*;
import javafx.scene.control.cell.PropertyValueFactory;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

public class AlertsPanelController {

    @FXML private TableView<Alert> alertsTable;
    @FXML private TableColumn<Alert, String> colTime;
    @FXML private TableColumn<Alert, Alert.AlertSeverity> colSeverity;
    @FXML private TableColumn<Alert, String> colType;
    @FXML private TableColumn<Alert, String> colSrcIp;
    @FXML private ComboBox<String> severityFilter;
    @FXML private TextField searchField;
    @FXML private Label lblAlertTotal;
    @FXML private TextArea alertDetail;

    private AlertService alertService;
    private FilteredList<Alert> filteredAlerts;

    private static final DateTimeFormatter FMT = DateTimeFormatter.ofPattern("HH:mm:ss");

    public void setAlertService(AlertService alertService) {
        this.alertService = alertService;
        severityFilter.setItems(FXCollections.observableArrayList("ALL", "LOW", "MEDIUM", "HIGH", "CRITICAL"));
        severityFilter.getSelectionModel().selectFirst();
        setupTable();
    }

    private void setupTable() {
        colTime.setCellValueFactory(data -> {
            String time = LocalDateTime.ofInstant(
                    Instant.ofEpochMilli(data.getValue().getTimestamp()),
                    ZoneId.systemDefault()).format(FMT);
            return new javafx.beans.property.SimpleStringProperty(time);
        });

        colSeverity.setCellValueFactory(data ->
                new javafx.beans.property.SimpleObjectProperty<>(data.getValue().getSeverity()));
        colSeverity.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(Alert.AlertSeverity sev, boolean empty) {
                super.updateItem(sev, empty);
                if (empty || sev == null) {
                    setGraphic(null);
                    setText(null);
                } else {
                    Label badge = new Label(sev.name());
                    badge.getStyleClass().add(sev.getCssClass());
                    badge.setStyle("-fx-font-size: 10; -fx-font-weight: bold; -fx-padding: 2 5;");
                    setGraphic(badge);
                    setText(null);
                }
            }
        });

        colType.setCellValueFactory(data ->
                new javafx.beans.property.SimpleStringProperty(data.getValue().getType()));

        colSrcIp.setCellValueFactory(data ->
                new javafx.beans.property.SimpleStringProperty(data.getValue().getSourceIp()));

        filteredAlerts = new FilteredList<>(alertService.getAlerts(), a -> true);

        severityFilter.valueProperty().addListener((obs, ov, nv) -> applyFilter());
        searchField.textProperty().addListener((obs, ov, nv) -> applyFilter());

        SortedList<Alert> sorted = new SortedList<>(filteredAlerts);
        sorted.comparatorProperty().bind(alertsTable.comparatorProperty());
        alertsTable.setItems(sorted);

        alertsTable.getSelectionModel().selectedItemProperty().addListener((obs, ov, alert) -> {
            if (alert != null) {
                alertDetail.setText(
                    "Severity: " + alert.getSeverity() + "\n" +
                    "Type:     " + alert.getType() + "\n" +
                    "Source:   " + alert.getSourceIp() + "\n" +
                    "Time:     " + alert.getFormattedTime() + "\n" +
                    "Acked:    " + alert.isAcknowledged() + "\n\n" +
                    alert.getMessage()
                );
            }
        });

        alertsTable.setRowFactory(tv -> new TableRow<>() {
            @Override
            protected void updateItem(Alert a, boolean empty) {
                super.updateItem(a, empty);
                if (a == null || empty) {
                    setStyle("");
                } else if (a.getSeverity() == Alert.AlertSeverity.CRITICAL) {
                    setStyle("-fx-background-color: #2d0000;");
                } else if (a.isAcknowledged()) {
                    setStyle("-fx-opacity: 0.5;");
                } else {
                    setStyle("");
                }
            }
        });

        lblAlertTotal.textProperty().bind(
                Bindings.size(alertService.getAlerts()).asString("%d alerts"));
    }

    private void applyFilter() {
        String sevFilter = severityFilter.getValue();
        String text = searchField.getText();

        filteredAlerts.setPredicate(a -> {
            boolean sevOk = sevFilter == null || sevFilter.equals("ALL") || a.getSeverity().name().equals(sevFilter);
            boolean textOk = text == null || text.isBlank()
                    || a.getMessage().toLowerCase().contains(text.toLowerCase())
                    || a.getSourceIp().contains(text)
                    || a.getType().toLowerCase().contains(text.toLowerCase());
            return sevOk && textOk;
        });
    }

    @FXML
    private void onBtnAcknowledgeAll() {
        alertService.acknowledgeAll();
        alertsTable.refresh();
    }

    @FXML
    private void onBtnClear() {
        alertService.clearAll();
    }
}
