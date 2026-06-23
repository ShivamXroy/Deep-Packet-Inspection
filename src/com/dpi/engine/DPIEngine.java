package com.dpi.engine;

import com.dpi.parser.PacketParser;
import com.dpi.parser.ParsedPacket;
import com.dpi.pcap.PcapReader;
import com.dpi.pcap.PcapWriter;
import com.dpi.pcap.RawPacket;
import com.dpi.rules.RuleManager;
import com.dpi.types.AppType;
import com.dpi.types.FiveTuple;
import com.dpi.types.PacketJob;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Multi-threaded DPI Engine.
 *
 * Pipeline:
 *   Reader Thread -> LB queues -> LB Threads -> FP queues -> FP Threads
 *                                                      -> output queue
 *                                                      -> Writer Thread -> output PCAP
 */
public class DPIEngine {

    public static class Config {
        public int    numLbs    = 2;
        public int    fpsPerLb  = 2;
        public String rulesFile = "";
    }

    private final Config      config;
    private final RuleManager rules;

    private List<LoadBalancer>  lbs;
    private List<FastPath>      fps;
    private TSQueue<PacketJob>  outputQueue;

    private final AtomicLong totalPackets  = new AtomicLong();
    private final AtomicLong totalBytes    = new AtomicLong();
    private final AtomicLong tcpPackets    = new AtomicLong();
    private final AtomicLong udpPackets    = new AtomicLong();
    private final AtomicLong forwarded     = new AtomicLong();
    private final AtomicLong dropped       = new AtomicLong();
    private final AtomicLong unsupported   = new AtomicLong();
    private final AtomicLong malformed     = new AtomicLong();
    private final AtomicLong directDropped = new AtomicLong();

    public DPIEngine(Config config, RuleManager rules) {
        this.config = config;
        this.rules  = rules;

        int totalFps = config.numLbs * config.fpsPerLb;
        System.out.println();
        System.out.println("==============================================================");
        System.out.println("DPI ENGINE v2.0 - Multi-threaded Java");
        System.out.println("==============================================================");
        System.out.printf(
                "Load Balancers: %d | FPs per LB: %d | Total FPs: %d%n",
                config.numLbs, config.fpsPerLb, totalFps);
        System.out.println("==============================================================");
        System.out.println();
    }

    public boolean process(String inputFile, String outputFile) {
        if (isSameFile(inputFile, outputFile)) return false;

        PcapReader reader = new PcapReader();
        if (!reader.open(inputFile)) return false;

        PcapWriter writer = new PcapWriter();
        if (!writer.open(outputFile)) {
            reader.close();
            return false;
        }
        writer.writeGlobalHeader(reader.getGlobalHeader());

        int totalFps = config.numLbs * config.fpsPerLb;
        outputQueue = new TSQueue<>(20_000);
        fps = new ArrayList<>();
        lbs = new ArrayList<>();

        for (int i = 0; i < totalFps; i++) {
            fps.add(new FastPath(i, rules, outputQueue));
        }
        for (int lb = 0; lb < config.numLbs; lb++) {
            int start = lb * config.fpsPerLb;
            lbs.add(new LoadBalancer(lb, fps.subList(start, start + config.fpsPerLb)));
        }

        fps.forEach(FastPath::start);
        lbs.forEach(LoadBalancer::start);

        Thread outputThread = new Thread(() -> {
            while (true) {
                PacketJob pkt = outputQueue.pop(50);
                if (pkt == null) {
                    if (outputQueue.isShutdown() && outputQueue.isEmpty()) break;
                    continue;
                }
                writer.writePacket(pkt.tsSec, pkt.tsUsec, pkt.data);
                forwarded.incrementAndGet();
            }
        }, "OutputWriter");
        outputThread.setDaemon(true);
        outputThread.start();

        System.out.println("[Reader] Processing packets...");
        RawPacket raw = new RawPacket();
        int pktId = 0;

        while (reader.readNextPacket(raw)) {
            ParsedPacket parsed = new ParsedPacket();
            boolean parsedOk = PacketParser.parse(raw, parsed);

            PacketJob job = new PacketJob();
            job.packetId = pktId++;
            job.tsSec = raw.header.tsSec;
            job.tsUsec = raw.header.tsUsec;
            job.data = raw.data;
            totalPackets.incrementAndGet();
            totalBytes.addAndGet(raw.data.length);

            boolean supported = parsedOk && parsed.hasIp && (parsed.hasTcp || parsed.hasUdp);
            if (!supported) {
                if (parsedOk) unsupported.incrementAndGet();
                else malformed.incrementAndGet();

                if (isExplicitlyBlocked(parsed)) {
                    directDropped.incrementAndGet();
                } else {
                    outputQueue.push(job);
                }
                continue;
            }

            job.tcpFlags = parsed.tcpFlags;
            job.payloadOffset = parsed.payloadOffset;
            job.payloadLength = parsed.payloadLength;
            job.tuple = new FiveTuple(
                    PacketParser.parseIp(parsed.srcIp),
                    PacketParser.parseIp(parsed.destIp),
                    parsed.srcPort,
                    parsed.destPort,
                    parsed.protocol);

            if (parsed.hasTcp) tcpPackets.incrementAndGet();
            else udpPackets.incrementAndGet();

            int lbIdx = Math.floorMod(job.tuple.hashCode(), lbs.size());
            lbs.get(lbIdx).getInputQueue().push(job);
        }

        System.out.printf("[Reader] Done reading %d packets%n", pktId);
        reader.close();

        lbs.forEach(LoadBalancer::stop);
        fps.forEach(FastPath::stop);

        long fpDropped = fps.stream().mapToLong(fp -> fp.dropped.get()).sum();
        dropped.set(directDropped.get() + fpDropped);

        outputQueue.shutdown();
        joinThread(outputThread);

        writer.close();
        printReport();

        System.out.println();
        System.out.println("Output written to: " + outputFile);
        return true;
    }

    private void printReport() {
        long total = totalPackets.get();

        System.out.println();
        System.out.println("==============================================================");
        System.out.println("PROCESSING REPORT");
        System.out.println("==============================================================");
        System.out.printf("Total Packets:   %12d%n", total);
        System.out.printf("Total Bytes:     %12d%n", totalBytes.get());
        System.out.printf("TCP Packets:     %12d%n", tcpPackets.get());
        System.out.printf("UDP Packets:     %12d%n", udpPackets.get());
        System.out.printf("Unsupported:     %12d%n", unsupported.get());
        System.out.printf("Malformed:       %12d%n", malformed.get());
        System.out.printf("Forwarded:       %12d%n", forwarded.get());
        System.out.printf("Dropped/Blocked: %12d%n", dropped.get());

        System.out.println();
        System.out.println("Thread Statistics");
        System.out.println("-----------------");
        for (LoadBalancer lb : lbs) {
            System.out.printf("LB%d dispatched: %12d%n", lbs.indexOf(lb), lb.getDispatched());
        }
        for (FastPath fp : fps) {
            System.out.printf("FP%d processed:  %12d%n", fps.indexOf(fp), fp.getProcessed());
        }

        System.out.println();
        System.out.println("Application Breakdown");
        System.out.println("---------------------");

        Map<AppType, Long> appCounts = new HashMap<>();
        Map<String, AppType> sniMap = new LinkedHashMap<>();

        for (FastPath fp : fps) {
            fp.getFlows().values().forEach(f -> {
                appCounts.merge(f.appType, 1L, Long::sum);
                if (!f.sni.isEmpty()) sniMap.putIfAbsent(f.sni, f.appType);
            });
        }

        if (appCounts.isEmpty()) {
            System.out.println("No classified flows.");
        } else {
            appCounts.entrySet().stream()
                    .sorted(Map.Entry.<AppType, Long>comparingByValue().reversed())
                    .forEach(e -> {
                        double pct = total > 0 ? 100.0 * e.getValue() / total : 0;
                        int barLen = (int)(pct / 5);
                        String bar = "#".repeat(Math.max(0, barLen));
                        System.out.printf(
                                "%-15s %8d %5.1f%% %s%n",
                                e.getKey().label(), e.getValue(), pct, bar);
                    });
        }

        if (!sniMap.isEmpty()) {
            System.out.println();
            System.out.println("Detected Domains/SNIs");
            System.out.println("---------------------");
            sniMap.forEach((sni, app) ->
                    System.out.printf("- %s -> %s%n", sni, app.label()));
        }
    }

    private boolean isExplicitlyBlocked(ParsedPacket parsed) {
        if (!parsed.hasIp || parsed.srcIp == null) return false;
        return rules.isBlocked(
                PacketParser.parseIp(parsed.srcIp),
                parsed.srcPort,
                parsed.destPort,
                AppType.UNKNOWN,
                "");
    }

    private static boolean isSameFile(String inputFile, String outputFile) {
        try {
            Path input = Path.of(inputFile).toAbsolutePath().normalize();
            Path output = Path.of(outputFile).toAbsolutePath().normalize();
            if (input.equals(output) ||
                    (Files.exists(input) && Files.exists(output) && Files.isSameFile(input, output))) {
                System.err.println("Error: Input and output PCAP must be different files.");
                return true;
            }
            return false;
        } catch (InvalidPathException | IOException e) {
            System.err.println("Error resolving input/output paths: " + e.getMessage());
            return true;
        }
    }

    private static void joinThread(Thread thread) {
        boolean interrupted = false;
        while (thread.isAlive()) {
            try {
                thread.join();
            } catch (InterruptedException e) {
                interrupted = true;
            }
        }
        if (interrupted) Thread.currentThread().interrupt();
    }
}
