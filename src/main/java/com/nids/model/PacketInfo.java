package com.nids.model;

public class PacketInfo {

    private final long timestamp;
    private final String sourceIp;
    private final String destinationIp;
    private final int sourcePort;
    private final int destinationPort;
    private final String protocol;
    private final int length;
    private final String flags;
    private final String rawSummary;

    public PacketInfo(long timestamp, String sourceIp, String destinationIp,
                      int sourcePort, int destinationPort, String protocol,
                      int length, String flags, String rawSummary) {
        this.timestamp = timestamp;
        this.sourceIp = sourceIp != null ? sourceIp : "0.0.0.0";
        this.destinationIp = destinationIp != null ? destinationIp : "0.0.0.0";
        this.sourcePort = sourcePort;
        this.destinationPort = destinationPort;
        this.protocol = protocol != null ? protocol : "OTHER";
        this.length = length;
        this.flags = flags != null ? flags : "";
        this.rawSummary = rawSummary != null ? rawSummary : "";
    }

    public long getTimestamp() { return timestamp; }
    public String getSourceIp() { return sourceIp; }
    public String getDestinationIp() { return destinationIp; }
    public int getSourcePort() { return sourcePort; }
    public int getDestinationPort() { return destinationPort; }
    public String getProtocol() { return protocol; }
    public int getLength() { return length; }
    public String getFlags() { return flags; }
    public String getRawSummary() { return rawSummary; }

    @Override
    public String toString() {
        return String.format("[%s] %s:%d -> %s:%d len=%d flags=%s",
                protocol, sourceIp, sourcePort, destinationIp, destinationPort, length, flags);
    }
}
