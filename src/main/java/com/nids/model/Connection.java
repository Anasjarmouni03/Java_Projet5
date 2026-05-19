package com.nids.model;

import javafx.beans.property.*;

public class Connection {

    public enum ConnectionState { ACTIVE, CLOSED, SUSPICIOUS }

    private final String connectionId;
    private final SimpleStringProperty sourceIp;
    private final SimpleIntegerProperty sourcePort;
    private final SimpleStringProperty destinationIp;
    private final SimpleIntegerProperty destinationPort;
    private final SimpleStringProperty protocol;
    private final SimpleLongProperty startTime;
    private final SimpleLongProperty lastSeenTime;
    private final SimpleLongProperty packetCount;
    private final SimpleLongProperty byteCount;
    private final SimpleObjectProperty<ConnectionState> state;

    public Connection(String sourceIp, int sourcePort, String destinationIp,
                      int destinationPort, String protocol) {
        this.connectionId = sourceIp + ":" + sourcePort + "->" + destinationIp + ":" + destinationPort;
        this.sourceIp = new SimpleStringProperty(sourceIp);
        this.sourcePort = new SimpleIntegerProperty(sourcePort);
        this.destinationIp = new SimpleStringProperty(destinationIp);
        this.destinationPort = new SimpleIntegerProperty(destinationPort);
        this.protocol = new SimpleStringProperty(protocol);
        long now = System.currentTimeMillis();
        this.startTime = new SimpleLongProperty(now);
        this.lastSeenTime = new SimpleLongProperty(now);
        this.packetCount = new SimpleLongProperty(1);
        this.byteCount = new SimpleLongProperty(0);
        this.state = new SimpleObjectProperty<>(ConnectionState.ACTIVE);
    }

    public void update(int bytes) {
        lastSeenTime.set(System.currentTimeMillis());
        packetCount.set(packetCount.get() + 1);
        byteCount.set(byteCount.get() + bytes);
    }

    public boolean isExpired(long currentTime, long timeoutMs) {
        return (currentTime - lastSeenTime.get()) > timeoutMs;
    }

    public String getConnectionId() { return connectionId; }

    public String getSourceIp() { return sourceIp.get(); }
    public SimpleStringProperty sourceIpProperty() { return sourceIp; }

    public int getSourcePort() { return sourcePort.get(); }
    public SimpleIntegerProperty sourcePortProperty() { return sourcePort; }

    public String getDestinationIp() { return destinationIp.get(); }
    public SimpleStringProperty destinationIpProperty() { return destinationIp; }

    public int getDestinationPort() { return destinationPort.get(); }
    public SimpleIntegerProperty destinationPortProperty() { return destinationPort; }

    public String getProtocol() { return protocol.get(); }
    public SimpleStringProperty protocolProperty() { return protocol; }

    public long getLastSeenTime() { return lastSeenTime.get(); }
    public SimpleLongProperty lastSeenTimeProperty() { return lastSeenTime; }

    public long getPacketCount() { return packetCount.get(); }
    public SimpleLongProperty packetCountProperty() { return packetCount; }

    public long getByteCount() { return byteCount.get(); }
    public SimpleLongProperty byteCountProperty() { return byteCount; }

    public ConnectionState getState() { return state.get(); }
    public SimpleObjectProperty<ConnectionState> stateProperty() { return state; }
    public void setState(ConnectionState s) { state.set(s); }
}
