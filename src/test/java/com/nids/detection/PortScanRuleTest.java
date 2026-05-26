package com.nids.detection;

import com.nids.model.Alert;
import com.nids.model.PacketInfo;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class PortScanRuleTest {

    private PortScanRule rule;
    private static final String SCANNER = "10.0.0.50";
    private static final String TARGET  = "192.168.1.1";

    @BeforeEach
    void setUp() { rule = new PortScanRule(); }

    /** Scanning 20 unique ports with SYN packets should trigger a vertical scan alert. */
    @Test
    void verticalScanTriggersAlert() {
        long now = System.currentTimeMillis(); // all in same window
        Alert alert = null;
        for (int port = 1; port <= 20; port++) {
            alert = rule.analyze(synPacket(SCANNER, TARGET, port, now));
            if (alert != null) break;
        }
        assertNotNull(alert, "20-port SYN scan should trigger PortScan alert");
        assertEquals("PortScan",              alert.getType());
        assertEquals(Alert.AlertSeverity.HIGH, alert.getSeverity());
        assertTrue(alert.getMessage().contains("Vertical"),
                "Message should indicate a vertical (many-port) scan");
    }

    /** ACK-only packets are NOT SYNs and must never count toward port scanning. */
    @Test
    void nonSynPacketsAreIgnored() {
        long now = System.currentTimeMillis();
        for (int port = 1; port <= 100; port++) {
            PacketInfo p = new PacketInfo(now, SCANNER, TARGET, 54321, port, "TCP", 40, "ACK", "");
            assertNull(rule.analyze(p), "ACK-only packets must not trigger port scan");
        }
    }

    /** SYN-ACK (response) packets must also not count as scans. */
    @Test
    void synAckPacketsAreIgnored() {
        long now = System.currentTimeMillis();
        for (int port = 1; port <= 100; port++) {
            PacketInfo p = new PacketInfo(now, SCANNER, TARGET, 54321, port, "TCP", 40, "SYN ACK", "");
            assertNull(rule.analyze(p), "SYN-ACK (response) packets must not trigger port scan");
        }
    }

    /** UDP packets are not TCP SYNs and must be ignored. */
    @Test
    void udpPacketsAreIgnored() {
        long now = System.currentTimeMillis();
        for (int port = 1; port <= 100; port++) {
            PacketInfo p = new PacketInfo(now, SCANNER, TARGET, 54321, port, "UDP", 40, "", "");
            assertNull(rule.analyze(p), "UDP packets must not count toward TCP port scan");
        }
    }

    /** After reset(), the port tracking window is cleared; a fresh scan must start over. */
    @Test
    void resetClearsPortTracking() {
        long now = System.currentTimeMillis();
        for (int port = 1; port <= 14; port++) rule.analyze(synPacket(SCANNER, TARGET, port, now));
        rule.reset();
        // After reset, one more packet must not trigger (was at 14/15 threshold)
        Alert a = rule.analyze(synPacket(SCANNER, TARGET, 1, now));
        assertNull(a, "After reset, a single SYN must not trigger immediately");
    }

    // ── helper ──────────────────────────────────────────────────────────────
    private PacketInfo synPacket(String src, String dst, int dstPort, long ts) {
        String summary = "TCP " + src + ":54321 -> " + dst + ":" + dstPort + " [SYN]";
        return new PacketInfo(ts, src, dst, 54321, dstPort, "TCP", 40, "SYN", summary);
    }
}
