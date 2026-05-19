package com.nids.detection;

import com.nids.model.Alert;
import com.nids.model.Alert.AlertSeverity;
import com.nids.model.PacketInfo;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

public class PortScanRule implements DetectionRule {

    private static final int PORT_THRESHOLD = 15;
    private static final int HOST_THRESHOLD = 8;
    private static final long WINDOW_MS = 5000;

    private final ConcurrentHashMap<String, Set<Integer>> portsPerSource = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Set<String>> hostsPerSource = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Long> windowStart = new ConcurrentHashMap<>();
    private volatile boolean enabled = true;

    @Override
    public Alert analyze(PacketInfo packet) {
        if (!enabled) return null;
        if (!"TCP".equals(packet.getProtocol())) return null;
        if (!packet.getFlags().contains("SYN") || packet.getFlags().contains("ACK")) return null;

        String src = packet.getSourceIp();
        long now = packet.getTimestamp();

        windowStart.compute(src, (k, start) -> {
            if (start == null || now - start > WINDOW_MS) {
                portsPerSource.remove(src);
                hostsPerSource.remove(src);
                return now;
            }
            return start;
        });

        portsPerSource.computeIfAbsent(src, k -> Collections.synchronizedSet(new HashSet<>()))
                      .add(packet.getDestinationPort());
        hostsPerSource.computeIfAbsent(src, k -> Collections.synchronizedSet(new HashSet<>()))
                      .add(packet.getDestinationIp());

        int portCount = portsPerSource.getOrDefault(src, Collections.emptySet()).size();
        int hostCount = hostsPerSource.getOrDefault(src, Collections.emptySet()).size();

        if (portCount >= PORT_THRESHOLD) {
            return new Alert(AlertSeverity.HIGH, "PortScan", src,
                    String.format("Vertical Port Scan: %s scanned %d ports on %s",
                            src, portCount, packet.getDestinationIp()));
        }

        if (hostCount >= HOST_THRESHOLD) {
            return new Alert(AlertSeverity.HIGH, "PortScan", src,
                    String.format("Horizontal Port Scan: %s scanned %d hosts (port %d)",
                            src, hostCount, packet.getDestinationPort()));
        }

        return null;
    }

    @Override
    public String getName() { return "Port Scan Detection"; }

    @Override
    public boolean isEnabled() { return enabled; }

    @Override
    public void setEnabled(boolean enabled) { this.enabled = enabled; }

    @Override
    public void reset() {
        portsPerSource.clear();
        hostsPerSource.clear();
        windowStart.clear();
    }
}
