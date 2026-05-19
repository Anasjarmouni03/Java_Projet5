package com.nids.model;

import javafx.scene.paint.Color;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.UUID;

public class Alert {

    public enum AlertSeverity {
        LOW, MEDIUM, HIGH, CRITICAL;

        public Color getColor() {
            return switch (this) {
                case LOW -> Color.web("#238636");
                case MEDIUM -> Color.web("#d29922");
                case HIGH -> Color.web("#e05c2b");
                case CRITICAL -> Color.web("#8b1a1a");
            };
        }

        public String getCssClass() {
            return "severity-" + name().toLowerCase();
        }
    }

    private static final DateTimeFormatter FMT = DateTimeFormatter.ofPattern("HH:mm:ss");

    private final String id;
    private final AlertSeverity severity;
    private final String type;
    private final String sourceIp;
    private final String message;
    private final long timestamp;
    private boolean acknowledged;

    public Alert(AlertSeverity severity, String type, String sourceIp, String message) {
        this.id = UUID.randomUUID().toString().substring(0, 8).toUpperCase();
        this.severity = severity;
        this.type = type;
        this.sourceIp = sourceIp;
        this.message = message;
        this.timestamp = System.currentTimeMillis();
        this.acknowledged = false;
    }

    public void acknowledge() {
        this.acknowledged = true;
    }

    public String[] toCsvRow() {
        return new String[]{
            id,
            getFormattedTime(),
            severity.name(),
            type,
            sourceIp,
            message,
            String.valueOf(acknowledged)
        };
    }

    public String getFormattedTime() {
        return LocalDateTime.ofInstant(Instant.ofEpochMilli(timestamp), ZoneId.systemDefault())
                            .format(FMT);
    }

    public String getId() { return id; }
    public AlertSeverity getSeverity() { return severity; }
    public String getType() { return type; }
    public String getSourceIp() { return sourceIp; }
    public String getMessage() { return message; }
    public long getTimestamp() { return timestamp; }
    public boolean isAcknowledged() { return acknowledged; }
}
