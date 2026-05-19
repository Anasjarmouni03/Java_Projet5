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

    public void setPacketConsumer(Consumer<PacketInfo> consumer) {
        this.packetConsumer = consumer;
    }

    public void setStatusConsumer(Consumer<String> consumer) {
        this.statusConsumer = consumer;
    }

    public void start(String interfaceName) {
        if (running) return;
        running = true;
        simulationMode = false;

        captureExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "packet-capture");
            t.setDaemon(true);
            return t;
        });

        captureExecutor.submit(() -> {
            try {
                PcapNetworkInterface nif = Pcaps.getDevByName(interfaceName);
                if (nif == null) throw new PcapNativeException("Interface not found: " + interfaceName);

                handle = nif.openLive(65536, PcapNetworkInterface.PromiscuousMode.PROMISCUOUS, 10);
                notifyStatus("LIVE on " + interfaceName);
                log.info("Started live capture on {}", interfaceName);

                PacketListener listener = rawPacket -> {
                    if (!running) return;
                    PacketInfo info = convertPacket(rawPacket);
                    if (info != null && packetConsumer != null) {
                        packetConsumer.accept(info);
                    }
                };

                try {
                    handle.loop(-1, listener);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }

            } catch (PcapNativeException | NotOpenException e) {
                log.warn("Pcap4J unavailable ({}), switching to simulation mode", e.getMessage());
                simulationMode = true;
                notifyStatus("SIMULATION MODE");
                runSimulation();
            }
        });
    }

    public void startSimulation() {
        if (running) return;
        running = true;
        simulationMode = true;
        captureExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "sim-traffic");
            t.setDaemon(true);
            return t;
        });
        notifyStatus("SIMULATION MODE");
        captureExecutor.submit(this::runSimulation);
    }

    private void runSimulation() {
        log.info("Starting simulated traffic generation");
        while (running) {
            try {
                PacketInfo p = simulator.nextPacket();
                if (packetConsumer != null) packetConsumer.accept(p);
                Thread.sleep(15);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    private PacketInfo convertPacket(Packet rawPacket) {
        if (rawPacket == null) return null;
        long ts = System.currentTimeMillis();
        String srcIp = "0.0.0.0", dstIp = "0.0.0.0";
        int srcPort = 0, dstPort = 0;
        String protocol = "OTHER", flags = "";
        StringBuilder summary = new StringBuilder();

        try {
            if (rawPacket.contains(ArpPacket.class)) {
                ArpPacket arp = rawPacket.get(ArpPacket.class);
                ArpPacket.ArpHeader h = arp.getHeader();
                srcIp = h.getSrcProtocolAddr().getHostAddress();
                dstIp = h.getDstProtocolAddr().getHostAddress();
                protocol = "ARP";
                String op = h.getOperation().equals(ArpOperation.REQUEST) ? "WHO-HAS" : "IS-AT";
                String mac = formatMac(h.getSrcHardwareAddr().getAddress());
                summary.append(op).append(" ").append(dstIp)
                       .append(" tell ").append(srcIp)
                       .append(" [MAC: ").append(mac).append("]");

            } else if (rawPacket.contains(IpV4Packet.class)) {
                IpV4Packet ip = rawPacket.get(IpV4Packet.class);
                srcIp = ip.getHeader().getSrcAddr().getHostAddress();
                dstIp = ip.getHeader().getDstAddr().getHostAddress();

                if (rawPacket.contains(TcpPacket.class)) {
                    TcpPacket tcp = rawPacket.get(TcpPacket.class);
                    srcPort = tcp.getHeader().getSrcPort().valueAsInt();
                    dstPort = tcp.getHeader().getDstPort().valueAsInt();
                    protocol = "TCP";
                    flags = buildFlags(tcp.getHeader());
                    summary.append("TCP ").append(srcIp).append(":").append(srcPort)
                           .append(" -> ").append(dstIp).append(":").append(dstPort)
                           .append(" [").append(flags).append("]");

                } else if (rawPacket.contains(UdpPacket.class)) {
                    UdpPacket udp = rawPacket.get(UdpPacket.class);
                    srcPort = udp.getHeader().getSrcPort().valueAsInt();
                    dstPort = udp.getHeader().getDstPort().valueAsInt();
                    protocol = "UDP";
                    summary.append("UDP ").append(srcIp).append(":").append(srcPort)
                           .append(" -> ").append(dstIp).append(":").append(dstPort);

                } else if (rawPacket.contains(IcmpV4CommonPacket.class)) {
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
                rawPacket.length(), flags, summary.toString());
    }

    private String buildFlags(TcpPacket.TcpHeader h) {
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

    private void notifyStatus(String status) {
        if (statusConsumer != null) statusConsumer.accept(status);
    }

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
            List<PcapNetworkInterface> devs = Pcaps.findAllDevs();
            for (PcapNetworkInterface dev : devs) {
                String display = dev.getName();
                if (dev.getDescription() != null && !dev.getDescription().isBlank()) {
                    display += "  [" + dev.getDescription() + "]";
                }
                names.add(display);
            }
        } catch (PcapNativeException e) {
            log.warn("Cannot list interfaces: {}", e.getMessage());
        }
        return names;
    }

    public boolean isSimulationMode() { return simulationMode; }
    public boolean isRunning() { return running; }
    public String getSimulatorScenario() { return simulator.getCurrentScenarioLabel(); }
}
