package com.nids.service;

import com.nids.detection.*;
import com.nids.model.Alert;
import com.nids.model.PacketInfo;
import com.nids.model.Statistics;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

public class DetectionEngine {

    private static final Logger log = LoggerFactory.getLogger(DetectionEngine.class);

    private final List<DetectionRule> rules;
    private final Statistics statistics;
    private final ExecutorService detectionExecutor;
    private Consumer<Alert> alertConsumer;

    public DetectionEngine(Statistics statistics) {
        this.statistics = statistics;
        this.rules = List.of(
            new DoSRule(),
            new PortScanRule(),
            new BruteForceRule(),
            new ARPSpoofRule()
        );
        this.detectionExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "detection-engine");
            t.setDaemon(true);
            return t;
        });
    }

    public void setAlertConsumer(Consumer<Alert> consumer) {
        this.alertConsumer = consumer;
    }

    public void submit(PacketInfo packet) {
        statistics.incrementPackets(packet.getLength());
        detectionExecutor.submit(() -> {
            for (DetectionRule rule : rules) {
                if (!rule.isEnabled()) continue;
                try {
                    Alert alert = rule.analyze(packet);
                    if (alert != null && alertConsumer != null) {
                        alertConsumer.accept(alert);
                    }
                } catch (Exception e) {
                    log.error("Rule {} threw exception", rule.getName(), e);
                }
            }
        });
    }

    public void resetAll() {
        rules.forEach(DetectionRule::reset);
        statistics.reset();
    }

    public List<DetectionRule> getRules() {
        return rules;
    }

    public void shutdown() {
        detectionExecutor.shutdownNow();
        try { detectionExecutor.awaitTermination(2, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
    }
}
