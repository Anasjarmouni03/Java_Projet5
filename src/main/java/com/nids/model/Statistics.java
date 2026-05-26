package com.nids.model;

import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Thread-safe statistics container.
 * All fields use Atomic types so they can be safely written from the
 * capture thread and read from the JavaFX Application Thread.
 */
public class Statistics {

    // ── totals ──────────────────────────────────────────────────────────────
    private final AtomicLong  totalPackets      = new AtomicLong(0);
    private final AtomicLong  totalBytes        = new AtomicLong(0);
    private final AtomicInteger totalAlerts     = new AtomicInteger(0);

    // ── protocol breakdown ──────────────────────────────────────────────────
    private final AtomicLong tcpPackets  = new AtomicLong(0);
    private final AtomicLong udpPackets  = new AtomicLong(0);
    private final AtomicLong icmpPackets = new AtomicLong(0);
    private final AtomicLong arpPackets  = new AtomicLong(0);
    private final AtomicLong otherPackets= new AtomicLong(0);

    // ── computed / volatile (set by UI timer every second) ──────────────────
    private volatile int activeConnections = 0;
    private volatile int packetsPerSecond  = 0;

    // ── write side (capture / detection threads) ────────────────────────────

    public void recordPacket(String protocol, int bytes) {
        totalPackets.incrementAndGet();
        totalBytes.addAndGet(bytes);
        switch (protocol) {
            case "TCP"  -> tcpPackets.incrementAndGet();
            case "UDP"  -> udpPackets.incrementAndGet();
            case "ICMP" -> icmpPackets.incrementAndGet();
            case "ARP"  -> arpPackets.incrementAndGet();
            default     -> otherPackets.incrementAndGet();
        }
    }

    public void incrementAlerts() { totalAlerts.incrementAndGet(); }

    public void setActiveConnections(int v) { activeConnections = v; }
    public void setPacketsPerSecond(int v)  { packetsPerSecond  = v; }

    public void reset() {
        totalPackets.set(0);
        totalBytes.set(0);
        totalAlerts.set(0);
        tcpPackets.set(0);
        udpPackets.set(0);
        icmpPackets.set(0);
        arpPackets.set(0);
        otherPackets.set(0);
        activeConnections = 0;
        packetsPerSecond  = 0;
    }

    // ── read side (FX thread) ───────────────────────────────────────────────

    public long getTotalPackets()      { return totalPackets.get(); }
    public long getTotalBytes()        { return totalBytes.get(); }
    public int  getTotalAlerts()       { return totalAlerts.get(); }

    public long getTcpPackets()        { return tcpPackets.get(); }
    public long getUdpPackets()        { return udpPackets.get(); }
    public long getIcmpPackets()       { return icmpPackets.get(); }
    public long getArpPackets()        { return arpPackets.get(); }
    public long getOtherPackets()      { return otherPackets.get(); }

    public int  getActiveConnections() { return activeConnections; }
    public int  getPacketsPerSecond()  { return packetsPerSecond; }
}
