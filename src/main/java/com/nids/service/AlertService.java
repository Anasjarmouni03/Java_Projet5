package com.nids.service;

import com.nids.model.Alert;
import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;

public class AlertService {

    private static final Logger alertLogger = LoggerFactory.getLogger("com.nids.service.AlertService");
    private static final long DEDUP_WINDOW_MS = 5000;

    private final ObservableList<Alert> alerts = FXCollections.observableArrayList();
    private final Map<String, Long> lastAlertTime = new ConcurrentHashMap<>();
    private Consumer<Alert> toastConsumer;

    public void setToastConsumer(Consumer<Alert> consumer) {
        this.toastConsumer = consumer;
    }

    public void onAlert(Alert alert) {
        String dedupKey = alert.getType() + ":" + alert.getSourceIp();
        long now = System.currentTimeMillis();

        Long lastTime = lastAlertTime.get(dedupKey);
        if (lastTime != null && (now - lastTime) < DEDUP_WINDOW_MS) {
            return;
        }
        lastAlertTime.put(dedupKey, now);

        alertLogger.warn("[{}] {} | src={} | {}",
                alert.getSeverity(), alert.getType(), alert.getSourceIp(), alert.getMessage());

        Platform.runLater(() -> {
            alerts.add(0, alert);
            if (alerts.size() > 500) alerts.remove(500, alerts.size());
            if (toastConsumer != null) toastConsumer.accept(alert);
        });
    }

    public void acknowledge(String alertId) {
        Platform.runLater(() -> {
            for (Alert a : alerts) {
                if (a.getId().equals(alertId)) {
                    a.acknowledge();
                    int idx = alerts.indexOf(a);
                    alerts.set(idx, a);
                    break;
                }
            }
        });
    }

    public void acknowledgeAll() {
        Platform.runLater(() -> {
            for (int i = 0; i < alerts.size(); i++) {
                Alert a = alerts.get(i);
                if (!a.isAcknowledged()) {
                    a.acknowledge();
                    alerts.set(i, a);
                }
            }
        });
    }

    public void clearAll() {
        Platform.runLater(alerts::clear);
        lastAlertTime.clear();
    }

    public ObservableList<Alert> getAlerts() { return alerts; }
}
