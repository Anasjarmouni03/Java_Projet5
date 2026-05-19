package com.nids.detection;

import com.nids.model.Alert;
import com.nids.model.PacketInfo;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class BruteForceRuleTest {

    private BruteForceRule rule;
    private static final String ATTACKER = "203.0.113.5";
    private static final String TARGET   = "192.168.1.10";

    @BeforeEach
    void setUp() {
        rule = new BruteForceRule();
    }

    @Test
    void sshBruteForceTriggersAlert() {
        long now = System.currentTimeMillis();
        Alert alert = null;
        for (int i = 0; i < 12; i++) {
            alert = rule.analyze(synPacket(ATTACKER, TARGET, 22, now));
            if (alert != null) break;
        }
        assertNotNull(alert, "12 SSH SYNs should trigger BruteForce alert");
        assertEquals("BruteForce", alert.getType());
        assertTrue(alert.getMessage().contains("SSH"), "Message should mention SSH");
        assertEquals(Alert.AlertSeverity.HIGH, alert.getSeverity());
    }

    @Test
    void randomPortsNotTreatedAsBruteForce() {
        long now = System.currentTimeMillis();
        for (int i = 0; i < 50; i++) {
            Alert a = rule.analyze(synPacket(ATTACKER, TARGET, 9999, now));
            assertNull(a, "Port 9999 is not monitored, should not trigger");
        }
    }

    @Test
    void httpBruteForceAlsoDetected() {
        long now = System.currentTimeMillis();
        Alert alert = null;
        for (int i = 0; i < 12; i++) {
            alert = rule.analyze(synPacket(ATTACKER, TARGET, 80, now));
            if (alert != null) break;
        }
        assertNotNull(alert);
        assertTrue(alert.getMessage().contains("HTTP") || alert.getMessage().contains("BruteForce"));
    }

    private PacketInfo synPacket(String src, String dst, int dstPort, long ts) {
        String summary = "TCP " + src + ":55000 -> " + dst + ":" + dstPort + " [SYN]";
        return new PacketInfo(ts, src, dst, 55000, dstPort, "TCP", 40, "SYN", summary);
    }
}
