package com.nids.detection;

import com.nids.model.Alert;
import com.nids.model.Alert.AlertSeverity;
import com.nids.model.PacketInfo;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.concurrent.ConcurrentHashMap;

public class BruteForceRule implements DetectionRule {

    private static final int THRESHOLD = 8;
    private static final long WINDOW_MS = 30_000;

    private final ConcurrentHashMap<String, Deque<Long>> attempts = new ConcurrentHashMap<>();
    private volatile boolean enabled = true;

    @Override
    public Alert analyze(PacketInfo packet) {
        if (!enabled) return null;
        if (!"TCP".equals(packet.getProtocol())) return null;

        int dstPort = packet.getDestinationPort();
        if (dstPort != 22 && dstPort != 80 && dstPort != 443 && dstPort != 21 && dstPort != 23) {
            return null;
        }

        if (!packet.getFlags().contains("SYN") || packet.getFlags().contains("ACK")) return null;

        String key = packet.getSourceIp() + ":" + dstPort;
        long now = packet.getTimestamp();

        attempts.compute(key, (k, deque) -> {
            if (deque == null) deque = new ArrayDeque<>();
            deque.addLast(now);
            while (!deque.isEmpty() && now - deque.peekFirst() > WINDOW_MS) {
                deque.pollFirst();
            }
            return deque;
        });

        Deque<Long> deque = attempts.get(key);
        if (deque != null && deque.size() >= THRESHOLD) {
            String service = serviceLabel(dstPort);
            return new Alert(AlertSeverity.HIGH, "BruteForce", packet.getSourceIp(),
                    String.format("Brute Force %s: %d connection attempts from %s to port %d",
                            service, deque.size(), packet.getSourceIp(), dstPort));
        }

        return null;
    }

    private String serviceLabel(int port) {
        return switch (port) {
            case 22 -> "SSH";
            case 21 -> "FTP";
            case 23 -> "Telnet";
            case 80 -> "HTTP";
            case 443 -> "HTTPS";
            default -> "Service";
        };
    }

    @Override
    public String getName() { return "Brute Force Detection"; }

    @Override
    public boolean isEnabled() { return enabled; }

    @Override
    public void setEnabled(boolean enabled) { this.enabled = enabled; }

    @Override
    public void reset() { attempts.clear(); }
}
