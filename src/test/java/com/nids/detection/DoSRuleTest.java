package com.nids.detection;

import com.nids.model.Alert;
import com.nids.model.PacketInfo;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class DoSRuleTest {

    private DoSRule rule;
    private static final String ATTACKER = "192.168.1.99";
    private static final String VICTIM   = "10.0.0.1";

    @BeforeEach
    void setUp() { rule = new DoSRule(); }

    /** 50 packets spread over 1 second — well below the 300 pps threshold. */
    @Test
    void normalTrafficDoesNotTrigger() {
        long base = System.currentTimeMillis();
        Alert alert = null;
        for (int i = 0; i < 50; i++) {
            // 50 packets over 1000 ms → ~50 pps, well under 300 threshold
            alert = rule.analyze(makePacket(ATTACKER, VICTIM, base + i * 20));
        }
        assertNull(alert, "50 pps should not trigger the DoS rule");
    }

    /**
     * 350 packets all within the same 1-second sliding window.
     * Using the same timestamp means none are pruned from the deque —
     * identical to 350 packets arriving simultaneously, which is a valid
     * flood scenario.
     */
    @Test
    void highRateFromSingleSourceTriggersDoS() {
        long now = System.currentTimeMillis();
        Alert alert = null;
        for (int i = 0; i < 400; i++) {
            // Same millisecond → nothing pruned → window grows to 400
            alert = rule.analyze(makePacket(ATTACKER, VICTIM, now));
            if (alert != null) break;
        }
        assertNotNull(alert, "400 pps from one source should trigger the DoS rule");
        assertEquals("DoS",                      alert.getType());
        assertEquals(Alert.AlertSeverity.CRITICAL, alert.getSeverity());
        assertEquals(ATTACKER,                    alert.getSourceIp());
        assertTrue(alert.getMessage().contains(ATTACKER),
                "Alert message should name the attacker IP");
    }

    /** Different sources each at 50 pps (total 200 pps) — no individual threshold crossed. */
    @Test
    void distributedLowRateDoesNotTriggerPerSource() {
        long now = System.currentTimeMillis();
        Alert alert = null;
        String[] sources = {"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"};
        for (int i = 0; i < 200; i++) {
            alert = rule.analyze(makePacket(sources[i % sources.length], VICTIM, now));
            // No single source exceeds 300 — should not fire on per-source check
        }
        // (DDoS might fire at 1000 total — not tested here intentionally)
        // Per-source alert must not be ATTACKER (different IPs)
        if (alert != null) {
            assertNotEquals("DoS", alert.getType(),
                    "No single source should trigger a per-source DoS at 50 pps each");
        }
    }

    /** Disabled rule must never fire regardless of rate. */
    @Test
    void disabledRuleNeverFires() {
        rule.setEnabled(false);
        long now = System.currentTimeMillis();
        for (int i = 0; i < 1000; i++) {
            Alert a = rule.analyze(makePacket(ATTACKER, VICTIM, now));
            assertNull(a, "Disabled rule must not fire");
        }
    }

    /** After reset(), a single packet must not trigger. */
    @Test
    void resetClearsState() {
        long now = System.currentTimeMillis();
        for (int i = 0; i < 400; i++) rule.analyze(makePacket(ATTACKER, VICTIM, now));
        rule.reset();
        Alert alert = rule.analyze(makePacket(ATTACKER, VICTIM, now));
        assertNull(alert, "After reset, first packet must not trigger");
    }

    // ── helper ──────────────────────────────────────────────────────────────
    private PacketInfo makePacket(String src, String dst, long ts) {
        return new PacketInfo(ts, src, dst, 12345, 80, "UDP", 60, "", "UDP " + src + " -> " + dst);
    }
}
