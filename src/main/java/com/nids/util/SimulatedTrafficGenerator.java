package com.nids.util;

import com.nids.model.PacketInfo;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/**
 * Generates realistic synthetic network traffic for demo/test environments
 * where Pcap4J/Npcap is not available.
 *
 * Key design: each scenario returns a BATCH of packets and specifies a
 * sleep interval, so that attack scenarios can produce 500-1000+ pps
 * without blocking the CPU.
 */
public class SimulatedTrafficGenerator {

    public enum Scenario {
        NORMAL, DOS_ATTACK, PORT_SCAN, BRUTE_FORCE, ARP_SPOOF;

        public String label() {
            return switch (this) {
                case NORMAL      -> "Normal Traffic";
                case DOS_ATTACK  -> "⚠ DoS/DDoS Attack";
                case PORT_SCAN   -> "⚠ Port Scan";
                case BRUTE_FORCE -> "⚠ Brute Force (SSH)";
                case ARP_SPOOF   -> "⚠ ARP Spoofing";
            };
        }
    }

    // ── LAN hosts ───────────────────────────────────────────────────────────
    private static final String[] LAN_HOSTS = {
        "192.168.1.10", "192.168.1.11", "192.168.1.12",
        "192.168.1.20", "192.168.1.30", "192.168.1.50",
        "192.168.1.100","192.168.1.101","10.0.0.5","10.0.0.6"
    };
    private static final String[] INTERNET_HOSTS = {
        "8.8.8.8","1.1.1.1","104.16.0.1","151.101.0.1",
        "172.217.0.14","13.32.0.1","52.84.0.1","185.199.108.1"
    };
    private static final String GATEWAY      = "192.168.1.1";
    private static final String ATTACKER_EXT = "45.33.32.156";   // external attacker
    private static final String ATTACKER_2   = "198.51.100.25";  // second source (DDoS)
    private static final String VICTIM_IP    = "192.168.1.1";    // gateway / server

    // ── scenario settings ────────────────────────────────────────────────────
    // batchSize = packets emitted per tick; sleepMs = delay between ticks
    // effective pps ≈ batchSize * 1000 / sleepMs
    private static final int[]  BATCH_SIZES  = { 2, 10, 4, 3, 1  }; // per scenario
    private static final long[] SLEEP_MS     = { 20, 8, 15, 25, 400 }; // ms between batches
    private static final int[]  DURATIONS    = { 60, 100, 50, 45, 15 }; // ticks per scenario

    // Normal traffic:  2 pkt / 20 ms  =  100 pps
    // DoS:            10 pkt /  8 ms  = 1250 pps  (well above 300 pps threshold)
    // Port scan:       4 pkt / 15 ms  =  267 pps
    // Brute force:     3 pkt / 25 ms  =  120 pps
    // ARP spoof:       1 pkt / 400ms  =    2.5 pps (slow, deliberate)

    private final Random rng = new Random();
    private Scenario currentScenario = Scenario.NORMAL;
    private int tickCount  = 0;
    private int scanPort   = 1;
    private int arpToggle  = 0;

    // ── public API ───────────────────────────────────────────────────────────

    /** Returns a batch of packets for this tick. Call repeatedly. */
    public List<PacketInfo> nextBatch() {
        int size = BATCH_SIZES[currentScenario.ordinal()];
        List<PacketInfo> batch = new ArrayList<>(size);
        for (int i = 0; i < size; i++) {
            batch.add(generate());
        }
        if (++tickCount >= DURATIONS[currentScenario.ordinal()]) {
            advanceScenario();
        }
        return batch;
    }

    /** How long to sleep after calling nextBatch(). */
    public long sleepMs() {
        return SLEEP_MS[currentScenario.ordinal()];
    }

    public Scenario getCurrentScenario() { return currentScenario; }
    public String getCurrentScenarioLabel() { return currentScenario.label(); }

    // ── internals ────────────────────────────────────────────────────────────

    private void advanceScenario() {
        Scenario[] vals = Scenario.values();
        currentScenario = vals[(currentScenario.ordinal() + 1) % vals.length];
        tickCount = 0;
        scanPort  = 1;
        arpToggle = 0;
    }

    private PacketInfo generate() {
        return switch (currentScenario) {
            case NORMAL      -> generateNormal();
            case DOS_ATTACK  -> generateDoS();
            case PORT_SCAN   -> generatePortScan();
            case BRUTE_FORCE -> generateBruteForce();
            case ARP_SPOOF   -> generateArpSpoof();
        };
    }

    // ── scenario generators ─────────────────────────────────────────────────

    private PacketInfo generateNormal() {
        // Mix of outbound (LAN → Internet) and inbound (Internet → LAN) traffic
        boolean outbound = rng.nextBoolean();
        String src = outbound ? LAN_HOSTS[rng.nextInt(LAN_HOSTS.length)]
                              : INTERNET_HOSTS[rng.nextInt(INTERNET_HOSTS.length)];
        String dst = outbound ? INTERNET_HOSTS[rng.nextInt(INTERNET_HOSTS.length)]
                              : LAN_HOSTS[rng.nextInt(LAN_HOSTS.length)];

        // Weighted service selection (HTTP most common)
        int[][] services = {{80,6},{443,6},{443,6},{53,17},{22,6},{25,6},{8080,6},{53,17},{110,6}};
        int[] svc = services[rng.nextInt(services.length)];
        int dstPort = svc[0];
        String proto = svc[1] == 6 ? "TCP" : "UDP";
        int srcPort = 1024 + rng.nextInt(60000);

        String[] tcpStates = {"SYN","SYN ACK","ACK","PSH ACK","PSH ACK","FIN ACK","RST"};
        String flags = proto.equals("TCP") ? tcpStates[rng.nextInt(tcpStates.length)] : "";
        int len = normalSize(dstPort);

        return make(System.currentTimeMillis(), src, dst, srcPort, dstPort, proto, len, flags);
    }

    private PacketInfo generateDoS() {
        // 70% from primary attacker, 30% from second (simulates DDoS)
        String src = rng.nextInt(10) < 7 ? ATTACKER_EXT : ATTACKER_2;
        int[] targets = {80, 80, 443, 53, 8080};
        int dstPort = targets[rng.nextInt(targets.length)];
        int srcPort  = 1024 + rng.nextInt(60000);
        boolean syn  = rng.nextInt(3) != 0; // mostly SYN flood
        String proto = syn ? "TCP" : "UDP";
        String flags = syn ? "SYN" : "";
        int len = 40 + rng.nextInt(60);
        return make(System.currentTimeMillis(), src, VICTIM_IP, srcPort, dstPort, proto, len, flags);
    }

    private PacketInfo generatePortScan() {
        if (scanPort > 1024) scanPort = 1;
        int port = scanPort++;
        return make(System.currentTimeMillis(), ATTACKER_EXT, VICTIM_IP, 54321, port, "TCP", 40, "SYN");
    }

    private PacketInfo generateBruteForce() {
        int srcPort = 1024 + rng.nextInt(60000);
        return make(System.currentTimeMillis(), ATTACKER_EXT, VICTIM_IP, srcPort, 22, "TCP", 40, "SYN");
    }

    private PacketInfo generateArpSpoof() {
        arpToggle = (arpToggle + 1) % 2;
        // Alternate between two MACs for the same gateway IP — classic ARP poison
        String mac = arpToggle == 0 ? "aa:bb:cc:dd:ee:ff" : "de:ad:be:ef:ca:fe";
        String summary = "IS-AT " + GATEWAY + " [MAC: " + mac + "] (from " + ATTACKER_EXT + ")";
        return new PacketInfo(System.currentTimeMillis(), ATTACKER_EXT, "255.255.255.255",
                0, 0, "ARP", 42, "", summary);
    }

    // ── helpers ──────────────────────────────────────────────────────────────

    private PacketInfo make(long ts, String src, String dst, int sp, int dp,
                            String proto, int len, String flags) {
        String summary = buildSummary(proto, src, sp, dst, dp, flags);
        return new PacketInfo(ts, src, dst, sp, dp, proto, len, flags, summary);
    }

    private String buildSummary(String proto, String src, int sp, String dst, int dp, String flags) {
        String base = proto + " " + src + ":" + sp + " -> " + dst + ":" + dp;
        return (flags != null && !flags.isBlank()) ? base + " [" + flags + "]" : base;
    }

    private int normalSize(int port) {
        return switch (port) {
            case 53  -> 40  + rng.nextInt(200);   // DNS: small
            case 22  -> 80  + rng.nextInt(100);   // SSH: medium-small
            case 80, 8080 -> 200 + rng.nextInt(1200); // HTTP: variable
            case 443 -> 100 + rng.nextInt(1300);  // TLS: variable
            default  -> 64  + rng.nextInt(1400);
        };
    }
}
