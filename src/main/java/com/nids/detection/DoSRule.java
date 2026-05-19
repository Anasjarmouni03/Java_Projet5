package com.nids.detection;

import com.nids.model.Alert;
import com.nids.model.Alert.AlertSeverity;
import com.nids.model.PacketInfo;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.concurrent.ConcurrentHashMap;

public class DoSRule implements DetectionRule {

    private static final int THRESHOLD_PPS = 300;
    private static final int DDOS_TOTAL_PPS = 1000;
    private static final long WINDOW_MS = 1000;

    private final ConcurrentHashMap<String, Deque<Long>> packetTimestamps = new ConcurrentHashMap<>();
    private volatile boolean enabled = true;

    @Override
    public Alert analyze(PacketInfo packet) {
        if (!enabled) return null;

        long now = packet.getTimestamp();
        String src = packet.getSourceIp();

        packetTimestamps.compute(src, (k, deque) -> {
            if (deque == null) deque = new ArrayDeque<>();
            deque.addLast(now);
            while (!deque.isEmpty() && now - deque.peekFirst() > WINDOW_MS) {
                deque.pollFirst();
            }
            return deque;
        });

        Deque<Long> srcDeque = packetTimestamps.get(src);
        if (srcDeque != null && srcDeque.size() > THRESHOLD_PPS) {
            return new Alert(AlertSeverity.CRITICAL, "DoS", src,
                    String.format("DoS Attack: %d packets/s from %s (threshold: %d)",
                            srcDeque.size(), src, THRESHOLD_PPS));
        }

        long totalPps = packetTimestamps.values().stream()
                .mapToLong(Deque::size).sum();
        if (totalPps > DDOS_TOTAL_PPS) {
            return new Alert(AlertSeverity.CRITICAL, "DDoS", src,
                    String.format("DDoS Attack: %d total packets/s from multiple sources", totalPps));
        }

        return null;
    }

    @Override
    public String getName() { return "DoS / DDoS Detection"; }

    @Override
    public boolean isEnabled() { return enabled; }

    @Override
    public void setEnabled(boolean enabled) { this.enabled = enabled; }

    @Override
    public void reset() { packetTimestamps.clear(); }
}
