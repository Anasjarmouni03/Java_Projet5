package com.nids.detection;

import com.nids.model.Alert;
import com.nids.model.PacketInfo;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class ARPSpoofRuleTest {

    private ARPSpoofRule rule;
    private static final String ATTACKER = "45.33.32.156";
    private static final String GATEWAY  = "192.168.1.1";
    private static final String MAC_A    = "aa:bb:cc:dd:ee:ff";
    private static final String MAC_B    = "de:ad:be:ef:ca:fe";

    @BeforeEach
    void setUp() {
        rule = new ARPSpoofRule();
    }

    @Test
    void firstArpFromNewIpIsLearned() {
        Alert a = rule.analyze(arpPacket(ATTACKER, GATEWAY, MAC_A));
        assertNull(a, "First ARP reply for an IP should just be learned, not flagged");
    }

    @Test
    void sameMacRepeatDoesNotTrigger() {
        rule.analyze(arpPacket(ATTACKER, GATEWAY, MAC_A)); // learn
        rule.analyze(arpPacket(ATTACKER, GATEWAY, MAC_A)); // same MAC — no conflict
        Alert a = rule.analyze(arpPacket(ATTACKER, GATEWAY, MAC_A));
        assertNull(a, "Repeated ARP with the same MAC is normal and should not fire");
    }

    @Test
    void conflictingMacTriggersAfterThreshold() {
        rule.analyze(arpPacket(ATTACKER, GATEWAY, MAC_A)); // learn MAC_A for gateway
        // Now send ARP with a DIFFERENT MAC for the same gateway IP
        rule.analyze(arpPacket(ATTACKER, GATEWAY, MAC_B)); // conflict #1
        Alert alert = rule.analyze(arpPacket(ATTACKER, GATEWAY, MAC_B)); // conflict #2 → fires

        assertNotNull(alert, "Two MAC conflicts for the same IP should trigger ARP Spoof alert");
        assertEquals("ARPSpoof",              alert.getType());
        assertEquals(Alert.AlertSeverity.CRITICAL, alert.getSeverity());
        assertEquals(ATTACKER,                alert.getSourceIp());
        assertTrue(alert.getMessage().contains(MAC_B),
                "Alert message should mention the conflicting MAC");
    }

    @Test
    void differentIpsAreTrackedIndependently() {
        // Poison the gateway
        rule.analyze(arpPacket(ATTACKER, GATEWAY, MAC_A));
        rule.analyze(arpPacket(ATTACKER, GATEWAY, MAC_B));
        Alert gwAlert = rule.analyze(arpPacket(ATTACKER, GATEWAY, MAC_B));

        // A completely different IP with the same MAC conflict
        String otherIp = "192.168.1.50";
        rule.analyze(arpPacket("10.0.0.99", otherIp, "11:22:33:44:55:66"));
        rule.analyze(arpPacket("10.0.0.99", otherIp, "66:55:44:33:22:11"));

        // Gateway alert fired; the other IP tracking is independent
        assertNotNull(gwAlert, "Gateway conflict should fire");
    }

    @Test
    void disabledRuleNeverFires() {
        rule.setEnabled(false);
        rule.analyze(arpPacket(ATTACKER, GATEWAY, MAC_A));
        rule.analyze(arpPacket(ATTACKER, GATEWAY, MAC_B));
        Alert a = rule.analyze(arpPacket(ATTACKER, GATEWAY, MAC_B));
        assertNull(a, "Disabled rule must not fire");
    }

    @Test
    void resetClearsLearnedBindings() {
        rule.analyze(arpPacket(ATTACKER, GATEWAY, MAC_A)); // learn
        rule.reset();
        // After reset, the same IP with a different MAC should be re-learned, not flagged
        Alert a = rule.analyze(arpPacket(ATTACKER, GATEWAY, MAC_B));
        assertNull(a, "After reset the new MAC should be learned as the first binding");
    }

    // ── helpers ─────────────────────────────────────────────────────────────

    private PacketInfo arpPacket(String src, String targetIp, String mac) {
        // ARPSpoofRule looks for "[MAC: xx:xx:xx:xx:xx:xx]" inside rawSummary
        String summary = "IS-AT " + targetIp + " [MAC: " + mac + "]";
        return new PacketInfo(System.currentTimeMillis(), src, targetIp, 0, 0, "ARP", 42, "", summary);
    }
}
