package com.nids.service;

import com.nids.model.PacketInfo;
import com.nids.util.SimulatedTrafficGenerator;
import org.pcap4j.core.*;
import org.pcap4j.packet.*;
import org.pcap4j.packet.namednumber.ArpOperation;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

public class PacketCaptureService {

    private static final Logger log = LoggerFactory.getLogger(PacketCaptureService.class);

    private PcapHandle handle;
    private ExecutorService captureExecutor;
    private boolean simulationMode = false;
    private volatile boolean running = false;
    private Consumer<PacketInfo> packetConsumer;
    private Consumer<String> statusConsumer;
    private final SimulatedTrafficGenerator simulator = new SimulatedTrafficGenerator();

    public void setPacketConsumer(Consumer<PacketInfo> consumer) { this.packetConsumer = consumer; }
    public void setStatusConsumer(Consumer<String> consumer)     { this.statusConsumer = consumer; }

    // ── live capture ─────────────────────────────────────────────────────────

    public void start(String interfaceName) {
        if (running) return;
        running = true;
        simulationMode = false;

        captureExecutor = daemon("packet-capture");
        captureExecutor.submit(() -> {
            try {
                PcapNetworkInterface nif = Pcaps.getDevByName(interfaceName);
                if (nif == null) throw new PcapNativeException("Interface not found: " + interfaceName);

                handle = nif.openLive(65536, PcapNetworkInterface.PromiscuousMode.PROMISCUOUS, 10);
                notifyStatus("LIVE  " + interfaceName);
                log.info("Live capture started on {}", interfaceName);

                // Pcap4J callback — called on this thread for every packet
                PacketListener listener = rawPacket -> {
                    if (!running) return;
                    PacketInfo info = convertPacket(rawPacket);
                    if (info != null && packetConsumer != null) packetConsumer.accept(info);
                };

                try { handle.loop(-1, listener); }
                catch (InterruptedException e) { Thread.currentThread().interrupt(); }

            } catch (PcapNativeException | NotOpenException e) {
                log.warn("Pcap4J unavailable ({}). Falling back to simulation mode.", e.getMessage());
                simulationMode = true;
                notifyStatus("SIMULATION MODE");
                runSimulation();
            }
        });
    }

    // ── simulation mode ──────────────────────────────────────────────────────

    public void startSimulation() {
        if (running) return;
        running = true;
        simulationMode = true;
        captureExecutor = daemon("sim-traffic");
        notifyStatus("SIMULATION MODE");
        captureExecutor.submit(this::runSimulation);
    }

    /**
     * Drives the simulator in batch mode.
     * Each tick emits multiple packets (scenario-dependent) then sleeps a
     * scenario-specific interval.  This decouples throughput from sleep
     * granularity — e.g. 10 packets / 8 ms sleep = ~1250 pps for DoS
     * without busy-spinning.
     */
    private void runSimulation() {
        log.info("Simulated traffic started");
        while (running) {
            try {
                List<PacketInfo> batch = simulator.nextBatch();
                if (packetConsumer != null) {
                    for (PacketInfo p : batch) packetConsumer.accept(p);
                }
                Thread.sleep(simulator.sleepMs());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    // ── Pcap4J → PacketInfo conversion ──────────────────────────────────────

    private PacketInfo convertPacket(Packet raw) {
        if (raw == null) return null;
        long   ts       = System.currentTimeMillis();
        String srcIp    = "0.0.0.0", dstIp = "0.0.0.0";
        int    srcPort  = 0, dstPort = 0;
        String protocol = "OTHER", flags = "";
        StringBuilder summary = new StringBuilder();

        try {
            if (raw.contains(ArpPacket.class)) {
                ArpPacket arp = raw.get(ArpPacket.class);
                ArpPacket.ArpHeader h = arp.getHeader();
                srcIp = h.getSrcProtocolAddr().getHostAddress();
                dstIp = h.getDstProtocolAddr().getHostAddress();
                protocol = "ARP";
                String op  = h.getOperation().equals(ArpOperation.REQUEST) ? "WHO-HAS" : "IS-AT";
                String mac = formatMac(h.getSrcHardwareAddr().getAddress());
                summary.append(op).append(" ").append(dstIp)
                       .append(" tell ").append(srcIp)
                       .append(" [MAC: ").append(mac).append("]");

            } else if (raw.contains(IpV4Packet.class)) {
                IpV4Packet ip = raw.get(IpV4Packet.class);
                srcIp = ip.getHeader().getSrcAddr().getHostAddress();
                dstIp = ip.getHeader().getDstAddr().getHostAddress();

                if (raw.contains(TcpPacket.class)) {
                    TcpPacket tcp = raw.get(TcpPacket.class);
                    srcPort = tcp.getHeader().getSrcPort().valueAsInt();
                    dstPort = tcp.getHeader().getDstPort().valueAsInt();
                    protocol = "TCP";
                    flags = buildTcpFlags(tcp.getHeader());
                    summary.append("TCP ").append(srcIp).append(":").append(srcPort)
                           .append(" -> ").append(dstIp).append(":").append(dstPort)
                           .append(" [").append(flags).append("]");

                } else if (raw.contains(UdpPacket.class)) {
                    UdpPacket udp = raw.get(UdpPacket.class);
                    srcPort  = udp.getHeader().getSrcPort().valueAsInt();
                    dstPort  = udp.getHeader().getDstPort().valueAsInt();
                    protocol = "UDP";
                    summary.append("UDP ").append(srcIp).append(":").append(srcPort)
                           .append(" -> ").append(dstIp).append(":").append(dstPort);

                } else if (raw.contains(IcmpV4CommonPacket.class)) {
                    protocol = "ICMP";
                    summary.append("ICMP ").append(srcIp).append(" -> ").append(dstIp);

                } else {
                    summary.append("IP ").append(srcIp).append(" -> ").append(dstIp);
                }
            }
        } catch (Exception e) {
            summary.append("Parse error: ").append(e.getMessage());
        }

        return new PacketInfo(ts, srcIp, dstIp, srcPort, dstPort, protocol,
                raw.length(), flags, summary.toString());
    }

    private String buildTcpFlags(TcpPacket.TcpHeader h) {
        StringBuilder sb = new StringBuilder();
        if (Boolean.TRUE.equals(h.getSyn())) sb.append("SYN ");
        if (Boolean.TRUE.equals(h.getAck())) sb.append("ACK ");
        if (Boolean.TRUE.equals(h.getFin())) sb.append("FIN ");
        if (Boolean.TRUE.equals(h.getRst())) sb.append("RST ");
        if (Boolean.TRUE.equals(h.getPsh())) sb.append("PSH ");
        return sb.toString().trim();
    }

    private String formatMac(byte[] bytes) {
        if (bytes == null) return "??:??:??:??:??:??";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < bytes.length; i++) {
            if (i > 0) sb.append(":");
            sb.append(String.format("%02x", bytes[i]));
        }
        return sb.toString();
    }

    // ── lifecycle ────────────────────────────────────────────────────────────

    public void stop() {
        running = false;
        if (handle != null && handle.isOpen()) {
            try { handle.breakLoop(); } catch (Exception ignored) {}
            handle.close();
        }
        if (captureExecutor != null) {
            captureExecutor.shutdownNow();
            try { captureExecutor.awaitTermination(2, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
        }
        log.info("Packet capture stopped");
    }

    public List<String> listInterfaces() {
        List<String> names = new ArrayList<>();
        try {
            for (PcapNetworkInterface dev : Pcaps.findAllDevs()) {
                String display = dev.getName();
                if (dev.getDescription() != null && !dev.getDescription().isBlank())
                    display += "  [" + dev.getDescription() + "]";
                // Append first IPv4 address if available
                dev.getAddresses().stream()
                   .filter(a -> a.getAddress() instanceof java.net.Inet4Address)
                   .findFirst()
                   .ifPresent(a -> {});  // description already contains it on most platforms
                names.add(display);
            }
        } catch (PcapNativeException e) {
            log.warn("Cannot enumerate interfaces: {}", e.getMessage());
        }
        return names;
    }

    // ── helpers ──────────────────────────────────────────────────────────────

    private ExecutorService daemon(String name) {
        return Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, name);
            t.setDaemon(true);
            return t;
        });
    }

    private void notifyStatus(String status) {
        if (statusConsumer != null) statusConsumer.accept(status);
    }

    public boolean isSimulationMode()   { return simulationMode; }
    public boolean isRunning()           { return running; }
    public String  getSimulatorScenario(){ return simulator.getCurrentScenarioLabel(); }
}
