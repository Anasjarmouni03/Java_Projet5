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
    void setUp() {
        rule = new PortScanRule();
    }

    @Test
    void verticalScanTriggersAlert() {
        long now = System.currentTimeMillis();
        Alert alert = null;
        for (int port = 1; port <= 20; port++) {
            alert = rule.analyze(synPacket(SCANNER, TARGET, port, now));
            if (alert != null) break;
        }
        assertNotNull(alert, "Scanning 20 ports should trigger PortScan alert");
        assertEquals("PortScan", alert.getType());
        assertEquals(Alert.AlertSeverity.HIGH, alert.getSeverity());
        assertTrue(alert.getMessage().contains("Vertical"));
    }

    @Test
    void nonSynPacketsAreIgnored() {
        long now = System.currentTimeMillis();
        for (int port = 1; port <= 100; port++) {
            PacketInfo p = new PacketInfo(now, SCANNER, TARGET, 54321, port, "TCP", 40, "ACK", "");
            Alert a = rule.analyze(p);
            assertNull(a, "ACK-only packets should not trigger port scan");
        }
    }

    @Test
    void resetClearsPortTracking() {
        long now = System.currentTimeMillis();
        for (int port = 1; port <= 14; port++) {
            rule.analyze(synPacket(SCANNER, TARGET, port, now));
        }
        rule.reset();
        Alert alert = rule.analyze(synPacket(SCANNER, TARGET, 1, now));
        assertNull(alert, "After reset, first packet should not trigger");
    }

    private PacketInfo synPacket(String src, String dst, int dstPort, long ts) {
        String summary = "TCP " + src + ":54321 -> " + dst + ":" + dstPort + " [SYN]";
        return new PacketInfo(ts, src, dst, 54321, dstPort, "TCP", 40, "SYN", summary);
    }
}
