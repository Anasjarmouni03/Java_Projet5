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
    void setUp() { rule = new BruteForceRule(); }

    /** 12 SYN connections to port 22 from one IP in the 30-second window = brute force. */
    @Test
    void sshBruteForceTriggersAlert() {
        long now = System.currentTimeMillis();
        Alert alert = null;
        for (int i = 0; i < 12; i++) {
            alert = rule.analyze(synPacket(ATTACKER, TARGET, 22, now + i)); // unique ts per packet
            if (alert != null) break;
        }
        assertNotNull(alert, "12 SSH SYNs must trigger a BruteForce alert");
        assertEquals("BruteForce",            alert.getType());
        assertEquals(Alert.AlertSeverity.HIGH, alert.getSeverity());
        assertEquals(ATTACKER,                alert.getSourceIp());
        assertTrue(alert.getMessage().contains("SSH"),
                "Alert message must mention 'SSH' for port 22 attacks");
    }

    /** FTP brute force on port 21. */
    @Test
    void ftpBruteForceTriggersAlert() {
        long now = System.currentTimeMillis();
        Alert alert = null;
        for (int i = 0; i < 12; i++) {
            alert = rule.analyze(synPacket(ATTACKER, TARGET, 21, now + i));
            if (alert != null) break;
        }
        assertNotNull(alert, "12 FTP SYNs must trigger a BruteForce alert");
        assertTrue(alert.getMessage().contains("FTP"),
                "Alert message must mention 'FTP' for port 21 attacks");
    }

    /** HTTP brute force on port 80. */
    @Test
    void httpBruteForceTriggersAlert() {
        long now = System.currentTimeMillis();
        Alert alert = null;
        for (int i = 0; i < 12; i++) {
            alert = rule.analyze(synPacket(ATTACKER, TARGET, 80, now + i));
            if (alert != null) break;
        }
        assertNotNull(alert, "12 HTTP SYNs must trigger a BruteForce alert");
        assertTrue(alert.getMessage().toUpperCase().contains("HTTP"),
                "Alert message must mention 'HTTP' for port 80 attacks");
    }

    /** Port 9999 is not monitored — unlimited SYNs must never trigger. */
    @Test
    void unmonitoredPortIsIgnored() {
        long now = System.currentTimeMillis();
        for (int i = 0; i < 100; i++) {
            Alert a = rule.analyze(synPacket(ATTACKER, TARGET, 9999, now + i));
            assertNull(a, "Unmonitored port 9999 must never trigger brute force detection");
        }
    }

    /**
     * 5 SYNs from the same IP but spread outside the 30-second window
     * should not accumulate and trigger.
     * (Simulated by using timestamps 31 seconds apart.)
     */
    @Test
    void attemptsOutsideWindowExpire() {
        long base = System.currentTimeMillis();
        for (int i = 0; i < 7; i++) {
            // Each packet is 5 seconds apart — within 30-s window, so they DO count
            rule.analyze(synPacket(ATTACKER, TARGET, 22, base + (long) i * 5000));
        }
        // Now jump 35 seconds forward — the window resets
        Alert a = rule.analyze(synPacket(ATTACKER, TARGET, 22, base + 35_000));
        // 8th packet at 35s should not fire (earlier ones are pruned)
        assertNull(a, "Packets older than 30 s must be pruned from the sliding window");
    }

    /** After reset(), counters clear and a fresh single packet must not trigger. */
    @Test
    void resetClearsState() {
        long now = System.currentTimeMillis();
        for (int i = 0; i < 12; i++) rule.analyze(synPacket(ATTACKER, TARGET, 22, now + i));
        rule.reset();
        Alert a = rule.analyze(synPacket(ATTACKER, TARGET, 22, now + 100));
        assertNull(a, "After reset, a single SYN must not trigger");
    }

    // ── helper ──────────────────────────────────────────────────────────────
    private PacketInfo synPacket(String src, String dst, int dstPort, long ts) {
        String summary = "TCP " + src + ":55000 -> " + dst + ":" + dstPort + " [SYN]";
        return new PacketInfo(ts, src, dst, 55000, dstPort, "TCP", 40, "SYN", summary);
    }
}
