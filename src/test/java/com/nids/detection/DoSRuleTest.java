package com.nids.detection;

import com.nids.model.Alert;
import com.nids.model.PacketInfo;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class DoSRuleTest {

    private DoSRule rule;
    private static final String ATTACKER = "192.168.1.99";

    @BeforeEach
    void setUp() {
        rule = new DoSRule();
    }

    @Test
    void normalTrafficDoesNotTrigger() {
        long now = System.currentTimeMillis();
        Alert alert = null;
        for (int i = 0; i < 50; i++) {
            alert = rule.analyze(makePacket(ATTACKER, "10.0.0.1", now));
        }
        assertNull(alert, "50 packets should not trigger DoS rule");
    }

    @Test
    void highRateFromSingleSourceTriggersDoS() {
        long now = System.currentTimeMillis();
        Alert alert = null;
        for (int i = 0; i < 400; i++) {
            alert = rule.analyze(makePacket(ATTACKER, "10.0.0.1", now));
            if (alert != null) break;
        }
        assertNotNull(alert, "400 packets/s from same source should trigger DoS");
        assertEquals("DoS", alert.getType());
        assertEquals(Alert.AlertSeverity.CRITICAL, alert.getSeverity());
        assertEquals(ATTACKER, alert.getSourceIp());
    }

    @Test
    void disabledRuleNeverFires() {
        rule.setEnabled(false);
        long now = System.currentTimeMillis();
        for (int i = 0; i < 1000; i++) {
            Alert a = rule.analyze(makePacket(ATTACKER, "10.0.0.1", now));
            assertNull(a, "Disabled rule should never fire");
        }
    }

    @Test
    void resetClearsState() {
        long now = System.currentTimeMillis();
        for (int i = 0; i < 400; i++) rule.analyze(makePacket(ATTACKER, "10.0.0.1", now));
        rule.reset();
        Alert alert = rule.analyze(makePacket(ATTACKER, "10.0.0.1", now));
        assertNull(alert, "After reset, single packet should not trigger");
    }

    private PacketInfo makePacket(String src, String dst, long ts) {
        return new PacketInfo(ts, src, dst, 12345, 80, "UDP", 60, "", "UDP " + src + " -> " + dst);
    }
}
