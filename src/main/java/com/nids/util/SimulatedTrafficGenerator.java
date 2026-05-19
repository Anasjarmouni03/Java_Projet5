package com.nids.util;

import com.nids.model.PacketInfo;

import java.util.Random;

public class SimulatedTrafficGenerator {

    private enum Scenario { NORMAL, DOS_ATTACK, PORT_SCAN, BRUTE_FORCE, ARP_SPOOF }

    private static final String[] NORMAL_IPS = {
        "192.168.1.10", "192.168.1.11", "192.168.1.12", "192.168.1.20",
        "192.168.1.30", "10.0.0.5", "10.0.0.6", "172.16.0.2"
    };

    private static final String ATTACKER_IP = "192.168.1.200";
    private static final String VICTIM_IP = "192.168.1.1";

    private final Random rng = new Random();
    private Scenario currentScenario = Scenario.NORMAL;
    private int scenarioPacketCount = 0;
    private int scanPort = 1;
    private int arpMacToggle = 0;

    public PacketInfo nextPacket() {
        scenarioPacketCount++;
        if (scenarioPacketCount > getScenarioDuration()) {
            advanceScenario();
        }
        return switch (currentScenario) {
            case NORMAL -> generateNormal();
            case DOS_ATTACK -> generateDoS();
            case PORT_SCAN -> generatePortScan();
            case BRUTE_FORCE -> generateBruteForce();
            case ARP_SPOOF -> generateArpSpoof();
        };
    }

    private int getScenarioDuration() {
        return switch (currentScenario) {
            case NORMAL -> 200;
            case DOS_ATTACK -> 400;
            case PORT_SCAN -> 150;
            case BRUTE_FORCE -> 120;
            case ARP_SPOOF -> 80;
        };
    }

    private void advanceScenario() {
        Scenario[] values = Scenario.values();
        currentScenario = values[(currentScenario.ordinal() + 1) % values.length];
        scenarioPacketCount = 0;
        scanPort = 1;
        arpMacToggle = 0;
    }

    private PacketInfo generateNormal() {
        String src = NORMAL_IPS[rng.nextInt(NORMAL_IPS.length)];
        String dst = NORMAL_IPS[rng.nextInt(NORMAL_IPS.length)];
        boolean isTcp = rng.nextBoolean();
        String proto = isTcp ? "TCP" : "UDP";
        int srcPort = 1024 + rng.nextInt(60000);
        int dstPort = pickCommonPort();
        String flags = isTcp ? pickNormalFlag() : "";
        int len = 64 + rng.nextInt(1436);
        String summary = proto + " " + src + ":" + srcPort + " -> " + dst + ":" + dstPort + " [" + flags + "]";
        return new PacketInfo(System.currentTimeMillis(), src, dst, srcPort, dstPort, proto, len, flags, summary);
    }

    private PacketInfo generateDoS() {
        String dst = VICTIM_IP;
        int dstPort = 80;
        int srcPort = 1024 + rng.nextInt(60000);
        String flags = "SYN";
        int len = 40 + rng.nextInt(20);
        String summary = "TCP " + ATTACKER_IP + ":" + srcPort + " -> " + dst + ":" + dstPort + " [SYN]";
        return new PacketInfo(System.currentTimeMillis(), ATTACKER_IP, dst, srcPort, dstPort, "TCP", len, flags, summary);
    }

    private PacketInfo generatePortScan() {
        if (scanPort > 1024) scanPort = 1;
        int dstPort = scanPort++;
        String flags = "SYN";
        int len = 40;
        String summary = "TCP " + ATTACKER_IP + ":12345 -> " + VICTIM_IP + ":" + dstPort + " [SYN]";
        return new PacketInfo(System.currentTimeMillis(), ATTACKER_IP, VICTIM_IP, 12345, dstPort, "TCP", len, flags, summary);
    }

    private PacketInfo generateBruteForce() {
        int srcPort = 1024 + rng.nextInt(60000);
        String flags = "SYN";
        int len = 40;
        String summary = "TCP " + ATTACKER_IP + ":" + srcPort + " -> " + VICTIM_IP + ":22 [SYN]";
        return new PacketInfo(System.currentTimeMillis(), ATTACKER_IP, VICTIM_IP, srcPort, 22, "TCP", len, flags, summary);
    }

    private PacketInfo generateArpSpoof() {
        arpMacToggle = (arpMacToggle + 1) % 2;
        String mac = arpMacToggle == 0 ? "aa:bb:cc:dd:ee:ff" : "11:22:33:44:55:66";
        String summary = "WHO-HAS " + VICTIM_IP + " tell " + ATTACKER_IP + " [MAC: " + mac + "]";
        return new PacketInfo(System.currentTimeMillis(), ATTACKER_IP, VICTIM_IP, 0, 0, "ARP", 42, "", summary);
    }

    private int pickCommonPort() {
        int[] ports = {80, 443, 22, 21, 25, 53, 8080, 3306, 5432, 27017};
        return ports[rng.nextInt(ports.length)];
    }

    private String pickNormalFlag() {
        String[] flags = {"SYN", "SYN ACK", "ACK", "FIN ACK", "PSH ACK"};
        return flags[rng.nextInt(flags.length)];
    }

    public Scenario getCurrentScenario() { return currentScenario; }

    public String getCurrentScenarioLabel() {
        return switch (currentScenario) {
            case NORMAL -> "Normal Traffic";
            case DOS_ATTACK -> "DoS Attack Simulation";
            case PORT_SCAN -> "Port Scan Simulation";
            case BRUTE_FORCE -> "Brute Force Simulation";
            case ARP_SPOOF -> "ARP Spoofing Simulation";
        };
    }
}
