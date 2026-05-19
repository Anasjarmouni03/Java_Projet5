package com.nids.detection;

import com.nids.model.Alert;
import com.nids.model.Alert.AlertSeverity;
import com.nids.model.PacketInfo;

import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class ARPSpoofRule implements DetectionRule {

    private static final int CONFLICT_THRESHOLD = 2;
    private static final Pattern MAC_PATTERN = Pattern.compile("\\[MAC: ([0-9a-f:]{17})\\]");

    private final ConcurrentHashMap<String, String> ipToMac = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Integer> conflictCount = new ConcurrentHashMap<>();
    private volatile boolean enabled = true;

    @Override
    public Alert analyze(PacketInfo packet) {
        if (!enabled) return null;
        if (!"ARP".equals(packet.getProtocol())) return null;

        String srcIp = packet.getSourceIp();
        String summary = packet.getRawSummary();

        Matcher m = MAC_PATTERN.matcher(summary);
        if (!m.find()) return null;
        String currentMac = m.group(1);

        String knownMac = ipToMac.putIfAbsent(srcIp, currentMac);
        if (knownMac != null && !knownMac.equals(currentMac)) {
            int count = conflictCount.merge(srcIp, 1, Integer::sum);
            if (count >= CONFLICT_THRESHOLD) {
                return new Alert(AlertSeverity.CRITICAL, "ARPSpoof", srcIp,
                        String.format("ARP Spoofing: IP %s claimed by MAC %s (known: %s), %d conflicts",
                                srcIp, currentMac, knownMac, count));
            }
        }

        return null;
    }

    @Override
    public String getName() { return "ARP Spoofing Detection"; }

    @Override
    public boolean isEnabled() { return enabled; }

    @Override
    public void setEnabled(boolean enabled) { this.enabled = enabled; }

    @Override
    public void reset() {
        ipToMac.clear();
        conflictCount.clear();
    }
}
