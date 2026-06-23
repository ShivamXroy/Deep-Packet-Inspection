package com.dpi;

import com.dpi.engine.DPIEngine;
import com.dpi.rules.RuleManager;

/**
 * Deep Packet Inspection Engine - Java port.
 *
 * Usage:
 *   java -cp out com.dpi.Main <input.pcap> <output.pcap> [options]
 *
 * Options:
 *   --block-ip <ip>        Block all traffic from this source IP
 *   --block-app <name>     Block application traffic
 *   --block-domain <dom>   Block domain traffic
 *   --block-port <port>    Block a source or destination port
 *   --rules <file>         Load blocking rules from a rules file
 *   --lbs <n>              Number of load-balancer threads
 *   --fps <n>              FastPath threads per load balancer
 */
public class Main {

    private static final int MAX_LBS = 64;
    private static final int MAX_FPS_PER_LB = 64;
    private static final int MAX_TOTAL_FAST_PATHS = 256;

    public static void main(String[] args) {
        if (args.length == 1 && (args[0].equals("--help") || args[0].equals("-h"))) {
            printUsage();
            return;
        }
        if (args.length < 2) {
            System.err.println("Error: Input and output PCAP paths are required.\n");
            printUsage();
            System.exit(1);
        }

        String inputFile  = args[0];
        String outputFile = args[1];

        DPIEngine.Config config = new DPIEngine.Config();
        RuleManager      rules  = new RuleManager();

        try {
            for (int i = 2; i < args.length; i++) {
                String option = args[i];
                switch (option) {
                    case "--block-ip" -> {
                        rules.blockIp(requireValue(args, i));
                        i++;
                    }
                    case "--block-app" -> {
                        String app = requireValue(args, i);
                        if (!rules.blockApp(app)) {
                            throw new IllegalArgumentException("Unknown application: " + app);
                        }
                        i++;
                    }
                    case "--block-domain" -> {
                        rules.blockDomain(requireValue(args, i));
                        i++;
                    }
                    case "--block-port" -> {
                        rules.blockPort(parsePort(requireValue(args, i)));
                        i++;
                    }
                    case "--rules" -> {
                        String rulesFile = requireValue(args, i);
                        if (!rules.loadRules(rulesFile)) {
                            throw new IllegalArgumentException("Unable to load rules file: " + rulesFile);
                        }
                        i++;
                    }
                    case "--lbs" -> {
                        config.numLbs = parseThreadCount(requireValue(args, i), "--lbs", MAX_LBS);
                        i++;
                    }
                    case "--fps" -> {
                        config.fpsPerLb = parseThreadCount(
                                requireValue(args, i), "--fps", MAX_FPS_PER_LB);
                        i++;
                    }
                    case "--help", "-h" -> {
                        printUsage();
                        return;
                    }
                    default -> throw new IllegalArgumentException("Unknown option: " + option);
                }
            }

            long totalFastPaths = (long) config.numLbs * config.fpsPerLb;
            if (totalFastPaths > MAX_TOTAL_FAST_PATHS) {
                throw new IllegalArgumentException(
                        "Total FastPath threads must not exceed " + MAX_TOTAL_FAST_PATHS +
                        " (--lbs x --fps). Requested: " + totalFastPaths);
            }
        } catch (IllegalArgumentException e) {
            System.err.println("Error: " + e.getMessage() + "\n");
            printUsage();
            System.exit(2);
        }

        DPIEngine engine = new DPIEngine(config, rules);
        boolean ok = engine.process(inputFile, outputFile);
        System.exit(ok ? 0 : 1);
    }

    private static String requireValue(String[] args, int optionIndex) {
        if (optionIndex + 1 >= args.length || args[optionIndex + 1].startsWith("--")) {
            throw new IllegalArgumentException("Missing value for " + args[optionIndex]);
        }
        String value = args[optionIndex + 1].trim();
        if (value.isEmpty()) {
            throw new IllegalArgumentException("Missing value for " + args[optionIndex]);
        }
        return value;
    }

    private static int parseThreadCount(String value, String option, int max) {
        int count;
        try {
            count = Integer.parseInt(value);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(option + " must be an integer between 1 and " + max);
        }
        if (count < 1 || count > max) {
            throw new IllegalArgumentException(option + " must be between 1 and " + max);
        }
        return count;
    }

    private static int parsePort(String value) {
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("--block-port must be an integer between 1 and 65535");
        }
    }

    private static void printUsage() {
        System.out.println("""
==============================================================
         DPI ENGINE v2.0 - Java Deep Packet Inspection
==============================================================

Usage:
  java -cp out com.dpi.Main <input.pcap> <output.pcap> [options]

Options:
  --block-ip <ip>          Block source IP
  --block-app <name>       Block application traffic
  --block-domain <domain>  Block detected domain or host text
  --block-port <port>      Block a source or destination port
  --rules <file>           Load rules from file
  --lbs <n>                Load-balancer threads, 1-64 (default: 2)
  --fps <n>                FastPath threads per LB, 1-64 (default: 2)
                            Total FastPath threads may not exceed 256

Supported app names:
  Google, YouTube, Facebook, Instagram, Twitter/X, Netflix, Amazon,
  Microsoft, Apple, WhatsApp, Telegram, TikTok, Spotify, Zoom, Discord, GitHub

Examples:
  java -cp out com.dpi.Main capture.pcap filtered-output.pcap
  java -cp out com.dpi.Main capture.pcap blocked-output.pcap --block-app YouTube
  java -cp out com.dpi.Main capture.pcap blocked-output.pcap --rules rules/sample-rules.txt

Notes:
  Use classic .pcap files, not .pcapng.
  Input and output files must be different.
""");
    }
}
