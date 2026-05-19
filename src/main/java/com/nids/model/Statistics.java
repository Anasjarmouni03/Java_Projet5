package com.nids.model;

import javafx.beans.property.*;

public class Statistics {

    private final SimpleLongProperty totalPackets = new SimpleLongProperty(0);
    private final SimpleLongProperty totalBytes = new SimpleLongProperty(0);
    private final SimpleIntegerProperty totalAlerts = new SimpleIntegerProperty(0);
    private final SimpleIntegerProperty activeConnections = new SimpleIntegerProperty(0);
    private final SimpleIntegerProperty packetsPerSecond = new SimpleIntegerProperty(0);
    private final SimpleIntegerProperty alertsLast60s = new SimpleIntegerProperty(0);

    public void incrementPackets(long bytes) {
        totalPackets.set(totalPackets.get() + 1);
        totalBytes.set(totalBytes.get() + bytes);
    }

    public void incrementAlerts() {
        totalAlerts.set(totalAlerts.get() + 1);
    }

    public void reset() {
        totalPackets.set(0);
        totalBytes.set(0);
        totalAlerts.set(0);
        activeConnections.set(0);
        packetsPerSecond.set(0);
        alertsLast60s.set(0);
    }

    public long getTotalPackets() { return totalPackets.get(); }
    public SimpleLongProperty totalPacketsProperty() { return totalPackets; }

    public long getTotalBytes() { return totalBytes.get(); }
    public SimpleLongProperty totalBytesProperty() { return totalBytes; }

    public int getTotalAlerts() { return totalAlerts.get(); }
    public SimpleIntegerProperty totalAlertsProperty() { return totalAlerts; }

    public int getActiveConnections() { return activeConnections.get(); }
    public SimpleIntegerProperty activeConnectionsProperty() { return activeConnections; }
    public void setActiveConnections(int v) { activeConnections.set(v); }

    public int getPacketsPerSecond() { return packetsPerSecond.get(); }
    public SimpleIntegerProperty packetsPerSecondProperty() { return packetsPerSecond; }
    public void setPacketsPerSecond(int v) { packetsPerSecond.set(v); }

    public int getAlertsLast60s() { return alertsLast60s.get(); }
    public SimpleIntegerProperty alertsLast60sProperty() { return alertsLast60s; }
    public void setAlertsLast60s(int v) { alertsLast60s.set(v); }
}
