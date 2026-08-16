# Deep Packet Inspection Engine - Java Packet Analyzer

**Owner:** Shivam Roy  
**Language:** Java 17  
**Project type:** Command-line network packet analyzer and PCAP filtering engine

---

## Table of Contents

1. [Project Overview](#project-overview)
2. [What This Project Does](#what-this-project-does)
3. [High-Level Architecture](#high-level-architecture)
4. [Repository Structure](#repository-structure)
5. [Execution Flow](#execution-flow)
6. [Packet Processing Pipeline](#packet-processing-pipeline)
7. [PCAP File Handling](#pcap-file-handling)
8. [Packet Parser Design](#packet-parser-design)
9. [Deep Packet Inspection Logic](#deep-packet-inspection-logic)
10. [Application Classification](#application-classification)
11. [Rule Engine](#rule-engine)
12. [Multi-Threading Model](#multi-threading-model)
13. [Statistics and Reports](#statistics-and-reports)
14. [Build and Run](#build-and-run)
15. [Rules File Format](#rules-file-format)
16. [Supported Protocols](#supported-protocols)
17. [Limitations](#limitations)
18. [Future Enhancements](#future-enhancements)

---

## Project Overview

This project is a **Deep Packet Inspection (DPI) based Java packet analyzer**. It reads a classic `.pcap` capture file, parses packets, identifies supported network and application-layer traffic, applies user-defined blocking rules, and writes all allowed packets into a new `.pcap` output file.

The project is built without external dependencies. It uses plain Java 17, custom PCAP parsing, custom packet parsing, thread-safe queues, and a multi-threaded producer-consumer architecture.

In simple terms:

```text
Input PCAP -> Parse packets -> Inspect payloads -> Apply rules -> Write filtered PCAP
```

The output file can be opened in tools such as Wireshark to inspect the traffic that was allowed by the engine.

---

## What This Project Does

The analyzer can:

- Read classic libpcap `.pcap` files.
- Detect PCAP endianness automatically while reading.
- Write a filtered `.pcap` file in little-endian PCAP format.
- Parse Ethernet frames.
- Parse IPv4 packets.
- Parse TCP and UDP headers.
- Extract TCP payload and UDP payload boundaries.
- Extract HTTP `Host` headers from unencrypted HTTP requests.
- Extract TLS SNI hostnames from TLS ClientHello packets.
- Extract DNS query names from DNS request packets.
- Classify traffic into known application categories.
- Block traffic by:
  - source IPv4 address
  - application name
  - detected domain or hostname
  - source or destination port
- Use multiple load balancer threads.
- Use multiple FastPath worker threads.
- Preserve flow affinity using 5-tuple hashing.
- Track packet, byte, protocol, forwarded, dropped, malformed, unsupported, and worker statistics.

---

## High-Level Architecture

```mermaid
flowchart LR
    A["Input .pcap file"] --> B["PcapReader"]
    B --> C["PacketParser"]
    C --> D{"IPv4 TCP/UDP?"}
    D -- "No" --> E{"Explicitly blocked?"}
    E -- "Yes" --> X["Drop packet"]
    E -- "No" --> W["Output queue"]
    D -- "Yes" --> F["PacketJob"]
    F --> G["LoadBalancer threads"]
    G --> H["FastPath worker threads"]
    H --> I["DPI extractors"]
    I --> J["RuleManager"]
    J -- "Blocked" --> X
    J -- "Allowed" --> W
    W --> K["Output writer thread"]
    K --> L["Filtered output .pcap"]
```

The architecture separates packet reading, parsing, load balancing, deep inspection, rule evaluation, and output writing into clear modules.

---

## Repository Structure

```text
Packet_analyzer/
|-- README.md
|-- rules/
|   `-- sample-rules.txt
`-- src/
    `-- com/
        `-- dpi/
            |-- Main.java
            |-- engine/
            |   |-- DPIEngine.java
            |   |-- FastPath.java
            |   |-- FlowEntry.java
            |   |-- LoadBalancer.java
            |   `-- TSQueue.java
            |-- extractor/
            |   |-- DNSExtractor.java
            |   |-- HTTPHostExtractor.java
            |   `-- SNIExtractor.java
            |-- parser/
            |   |-- PacketParser.java
            |   `-- ParsedPacket.java
            |-- pcap/
            |   |-- PcapGlobalHeader.java
            |   |-- PcapPacketHeader.java
            |   |-- PcapReader.java
            |   |-- PcapWriter.java
            |   `-- RawPacket.java
            |-- rules/
            |   `-- RuleManager.java
            `-- types/
                |-- AppType.java
                |-- FiveTuple.java
                `-- PacketJob.java
```

---

## Execution Flow

```mermaid
sequenceDiagram
    participant User
    participant Main
    participant Rules as RuleManager
    participant Engine as DPIEngine
    participant Reader as PcapReader
    participant Parser as PacketParser
    participant LB as LoadBalancer
    participant FP as FastPath
    participant Writer as PcapWriter

    User->>Main: Run java command with input/output/options
    Main->>Rules: Add CLI rules or load rules file
    Main->>Engine: process(input.pcap, output.pcap)
    Engine->>Reader: Open input PCAP
    Engine->>Writer: Open output PCAP
    Engine->>Writer: Write global PCAP header
    Engine->>LB: Start load balancer threads
    Engine->>FP: Start FastPath threads

    loop For each packet
        Reader->>Engine: RawPacket
        Engine->>Parser: Parse Ethernet/IP/TCP/UDP
        Parser-->>Engine: ParsedPacket
        Engine->>LB: Supported PacketJob
        LB->>FP: Dispatch by 5-tuple hash
        FP->>FP: Extract SNI/HTTP Host/DNS query
        FP->>Rules: Check blocking rules
        FP->>Writer: Forward allowed packet via output queue
    end

    Engine->>LB: Shutdown and drain
    Engine->>FP: Shutdown and drain
    Engine->>Writer: Close output PCAP
    Engine->>User: Print processing report
```

---

## Packet Processing Pipeline

The engine uses a staged pipeline:

```text
Reader Thread
    |
    v
PacketParser
    |
    v
Load Balancer Queues
    |
    v
LoadBalancer Threads
    |
    v
FastPath Queues
    |
    v
FastPath Worker Threads
    |
    v
Output Queue
    |
    v
Output Writer Thread
    |
    v
Filtered PCAP
```

Detailed pipeline:

```mermaid
flowchart TB
    subgraph Input["Input Stage"]
        A["PcapReader reads packet header + bytes"]
        B["RawPacket stores timestamp and packet data"]
    end

    subgraph Parsing["Parsing Stage"]
        C["PacketParser parses Ethernet"]
        D["PacketParser parses IPv4"]
        E["PacketParser parses TCP or UDP"]
        F["ParsedPacket contains extracted fields"]
    end

    subgraph Dispatch["Dispatch Stage"]
        G["Create PacketJob"]
        H["Build FiveTuple"]
        I["Hash FiveTuple to select LoadBalancer"]
        J["Hash FiveTuple again to select FastPath"]
    end

    subgraph Inspection["Inspection Stage"]
        K["FastPath maintains FlowEntry map"]
        L["SNIExtractor for HTTPS"]
        M["HTTPHostExtractor for HTTP"]
        N["DNSExtractor for DNS"]
        O["AppType classification"]
    end

    subgraph Decision["Decision Stage"]
        P["RuleManager checks IP, port, app, domain"]
        Q{"Forward or drop?"}
    end

    subgraph Output["Output Stage"]
        R["Allowed packets enter output queue"]
        S["PcapWriter writes packet records"]
        T["Filtered output .pcap"]
    end

    A --> B --> C --> D --> E --> F --> G --> H --> I --> J --> K
    K --> L
    K --> M
    K --> N
    L --> O
    M --> O
    N --> O
    O --> P --> Q
    Q -- "Allowed" --> R --> S --> T
    Q -- "Blocked" --> U["Dropped packet counter"]
```

---

## PCAP File Handling

### PCAP Reader

Implemented in:

```text
src/com/dpi/pcap/PcapReader.java
```

Responsibilities:

- Opens a `.pcap` file.
- Reads the 24-byte global PCAP header.
- Detects whether the file is little-endian or big-endian.
- Reads each packet record:
  - timestamp seconds
  - timestamp microseconds
  - captured length
  - original length
  - packet bytes
- Rejects invalid PCAP magic numbers.
- Rejects invalid packet lengths larger than `65535`.

### PCAP Writer

Implemented in:

```text
src/com/dpi/pcap/PcapWriter.java
```

Responsibilities:

- Creates the filtered output `.pcap`.
- Writes a PCAP global header.
- Writes allowed packet records.
- Preserves packet timestamps from the input capture.
- Uses synchronized methods so output writing remains thread-safe.
- Writes output in little-endian PCAP format.

### PCAP Structure

```mermaid
flowchart LR
    A["Magic Number<br/>32 bits"] --> B["Version Major<br/>16 bits"]
    B --> C["Version Minor<br/>16 bits"]
    C --> D["Timezone<br/>32 bits"]
    D --> E["Sigfigs<br/>32 bits"]
    E --> F["Snaplen<br/>32 bits"]
    F --> G["Network Link Type<br/>32 bits"]
```

Each packet record then follows this structure:

```mermaid
flowchart LR
    A["Timestamp Seconds<br/>32 bits"] --> B["Timestamp Microseconds<br/>32 bits"]
    B --> C["Included Length<br/>32 bits"]
    C --> D["Original Length<br/>32 bits"]
    D --> E["Captured Packet Bytes<br/>variable length"]
```

---

## Packet Parser Design

Implemented in:

```text
src/com/dpi/parser/PacketParser.java
src/com/dpi/parser/ParsedPacket.java
```

The parser works from the outside layer inward:

```text
Ethernet -> IPv4 -> TCP/UDP -> Payload
```

```mermaid
flowchart LR
    A["Raw packet bytes"] --> B["Ethernet header"]
    B --> C{"EtherType = 0x0800?"}
    C -- "No" --> D["Unsupported non-IPv4 packet"]
    C -- "Yes" --> E["IPv4 header"]
    E --> F{"Protocol?"}
    F -- "TCP = 6" --> G["TCP header"]
    F -- "UDP = 17" --> H["UDP header"]
    F -- "Other" --> I["Unsupported IP protocol"]
    G --> J["Payload offset + length"]
    H --> J
```

### Ethernet Parsing

The parser reads:

- destination MAC address
- source MAC address
- EtherType

Only IPv4 packets with EtherType `0x0800` are fully parsed.

### IPv4 Parsing

The parser reads:

- IPv4 version
- IP header length
- TTL
- protocol number
- source IP address
- destination IP address

The parser validates:

- packet is long enough for IPv4
- version is `4`
- IP header length is at least 20 bytes
- packet contains the full IP header

### TCP Parsing

For TCP packets, the parser reads:

- source port
- destination port
- sequence number
- acknowledgement number
- TCP header length
- TCP flags
- payload offset
- payload length

### UDP Parsing

For UDP packets, the parser reads:

- source port
- destination port
- payload offset
- payload length

### Supported Protocol Constants

| Protocol | Number | Support |
| --- | ---: | --- |
| ICMP | 1 | Recognized constant only |
| TCP | 6 | Parsed and inspected |
| UDP | 17 | Parsed and inspected |
| IPv6 | EtherType `0x86DD` | Recognized constant only |
| ARP | EtherType `0x0806` | Recognized constant only |

---

## Deep Packet Inspection Logic

DPI happens inside:

```text
src/com/dpi/engine/FastPath.java
```

Each FastPath worker:

1. Receives a `PacketJob`.
2. Finds or creates a `FlowEntry` using the packet's `FiveTuple`.
3. Updates packet and byte counters for that flow.
4. Attempts application classification if the flow is not already classified.
5. Evaluates blocking rules.
6. Drops blocked packets.
7. Pushes allowed packets to the output queue.

```mermaid
flowchart TD
    A["FastPath receives PacketJob"] --> B["Lookup FlowEntry by FiveTuple"]
    B --> C{"Flow already classified?"}
    C -- "Yes" --> H["Use existing flow classification"]
    C -- "No" --> D{"Destination port"}
    D -- "443" --> E["Try TLS SNI extraction"]
    D -- "80" --> F["Try HTTP Host extraction"]
    D -- "53 or source 53" --> G["Try DNS query extraction"]
    D -- "Other" --> H
    E --> I["Map hostname to AppType"]
    F --> I
    G --> I
    I --> J["RuleManager evaluates rules"]
    H --> J
    J --> K{"Blocked?"}
    K -- "Yes" --> L["Drop packet"]
    K -- "No" --> M["Forward packet"]
```

---

## Application Classification

Implemented in:

```text
src/com/dpi/types/AppType.java
```

The project classifies traffic using hostnames extracted from:

- TLS SNI
- HTTP Host
- DNS query names

Supported application labels:

| AppType | Label |
| --- | --- |
| `UNKNOWN` | Unknown |
| `HTTP` | HTTP |
| `HTTPS` | HTTPS |
| `DNS` | DNS |
| `TLS` | TLS |
| `QUIC` | QUIC |
| `GOOGLE` | Google |
| `FACEBOOK` | Facebook |
| `YOUTUBE` | YouTube |
| `TWITTER` | Twitter/X |
| `INSTAGRAM` | Instagram |
| `NETFLIX` | Netflix |
| `AMAZON` | Amazon |
| `MICROSOFT` | Microsoft |
| `APPLE` | Apple |
| `WHATSAPP` | WhatsApp |
| `TELEGRAM` | Telegram |
| `TIKTOK` | TikTok |
| `SPOTIFY` | Spotify |
| `ZOOM` | Zoom |
| `DISCORD` | Discord |
| `GITHUB` | GitHub |
| `CLOUDFLARE` | Cloudflare |

Classification is based on substring and suffix checks. For example:

- `youtube`, `ytimg`, `youtu.be` -> YouTube
- `facebook`, `fbcdn`, `fb.com`, `meta.com` -> Facebook
- `github`, `githubusercontent` -> GitHub
- `google`, `gstatic`, `googleapis` -> Google

If SNI exists but does not match a known application, the flow is classified as `HTTPS`.

---

## Rule Engine

Implemented in:

```text
src/com/dpi/rules/RuleManager.java
```

The rule engine is thread-safe and supports four blocking categories.

```mermaid
flowchart TD
    A["Packet or flow"] --> B{"Source IP blocked?"}
    B -- "Yes" --> X["DROP: IP rule"]
    B -- "No" --> C{"Source port blocked?"}
    C -- "Yes" --> Y["DROP: Port rule"]
    C -- "No" --> D{"Destination port blocked?"}
    D -- "Yes" --> Z["DROP: Port rule"]
    D -- "No" --> E{"Application blocked?"}
    E -- "Yes" --> U["DROP: App rule"]
    E -- "No" --> F{"Domain blocked?"}
    F -- "Yes" --> V["DROP: Domain rule"]
    F -- "No" --> G["FORWARD"]
```

### Rule Types

| Rule Type | Method | Behavior |
| --- | --- | --- |
| Source IP | `blockIp(String ip)` | Blocks packets from a source IPv4 address |
| Application | `blockApp(String name)` | Blocks classified application traffic |
| Domain | `blockDomain(String domain)` | Blocks detected SNI, HTTP Host, or DNS query text |
| Port | `blockPort(int port)` | Blocks source or destination port |

### Domain Matching

Domain rules are case-insensitive.

Normal domain rules use substring matching:

```text
facebook
```

This can match:

```text
www.facebook.com
static.facebook.com
facebook.net
```

Wildcard-style suffix rules beginning with `*.` are also supported:

```text
*.example.com
```

This can match:

```text
api.example.com
cdn.example.com
example.com
```

---

## Multi-Threading Model

The engine is designed as a multi-threaded packet-processing pipeline.

```mermaid
flowchart LR
    R["Reader thread"] --> LBQ1["LB queue 0"]
    R --> LBQ2["LB queue 1"]

    LBQ1 --> LB1["LoadBalancer 0"]
    LBQ2 --> LB2["LoadBalancer 1"]

    LB1 --> FPQ1["FP queue 0"]
    LB1 --> FPQ2["FP queue 1"]
    LB2 --> FPQ3["FP queue 2"]
    LB2 --> FPQ4["FP queue 3"]

    FPQ1 --> FP1["FastPath 0"]
    FPQ2 --> FP2["FastPath 1"]
    FPQ3 --> FP3["FastPath 2"]
    FPQ4 --> FP4["FastPath 3"]

    FP1 --> OQ["Output queue"]
    FP2 --> OQ
    FP3 --> OQ
    FP4 --> OQ

    OQ --> W["Output writer thread"]
```

Default thread configuration:

| Component | Default |
| --- | ---: |
| Load balancer threads | 2 |
| FastPath threads per load balancer | 2 |
| Total FastPath threads | 4 |

Runtime limits:

| Option | Limit |
| --- | ---: |
| `--lbs` | 1 to 64 |
| `--fps` | 1 to 64 |
| `--lbs x --fps` | Maximum 256 total FastPath threads |

### Flow Affinity

Flow affinity means packets from the same network flow should go to the same worker thread.

The project uses a `FiveTuple`:

```text
source IP + destination IP + source port + destination port + protocol
```

That tuple is hashed to choose:

1. a load balancer queue
2. a FastPath worker under that load balancer

```mermaid
flowchart TD
    A["Packet"] --> B["Build FiveTuple"]
    B --> C["FiveTuple.hashCode()"]
    C --> D["Select LoadBalancer"]
    D --> E["Select FastPath"]
    E --> F["Same flow reaches same worker"]
    F --> G["FlowEntry state stays local to worker"]
```

This avoids sharing every flow table across all worker threads.

### Thread-Safe Queue

Implemented in:

```text
src/com/dpi/engine/TSQueue.java
```

`TSQueue` wraps a bounded `LinkedBlockingQueue`.

Queue behavior:

- producers wait if the queue is full
- consumers use timed polling
- queues can be shut down
- consumers can drain remaining packets after shutdown
- pushing to a shutdown queue raises an error

Queue capacities:

| Queue | Capacity |
| --- | ---: |
| LoadBalancer input queue | 10,000 |
| FastPath input queue | 10,000 |
| Output queue | 20,000 |

---

## Key Classes

| Class | Package | Responsibility |
| --- | --- | --- |
| `Main` | `com.dpi` | Parses command-line arguments, loads rules, starts the engine |
| `DPIEngine` | `com.dpi.engine` | Coordinates PCAP reading, parsing, threading, output, and final report |
| `LoadBalancer` | `com.dpi.engine` | Dispatches packets to FastPath workers using 5-tuple hashing |
| `FastPath` | `com.dpi.engine` | Maintains flow state, performs DPI, applies rules |
| `FlowEntry` | `com.dpi.engine` | Stores per-flow app classification, SNI/domain, byte and packet counts |
| `TSQueue` | `com.dpi.engine` | Bounded thread-safe queue between pipeline stages |
| `PacketParser` | `com.dpi.parser` | Parses Ethernet, IPv4, TCP, UDP, and payload offsets |
| `ParsedPacket` | `com.dpi.parser` | Holds extracted packet fields |
| `PcapReader` | `com.dpi.pcap` | Reads classic PCAP files |
| `PcapWriter` | `com.dpi.pcap` | Writes filtered PCAP output |
| `RawPacket` | `com.dpi.pcap` | Stores one captured packet and its PCAP record header |
| `RuleManager` | `com.dpi.rules` | Stores and evaluates blocking rules |
| `AppType` | `com.dpi.types` | Defines app categories and hostname classification rules |
| `FiveTuple` | `com.dpi.types` | Represents a network flow identity |
| `PacketJob` | `com.dpi.types` | Packet object passed between queues |
| `SNIExtractor` | `com.dpi.extractor` | Extracts TLS Server Name Indication |
| `HTTPHostExtractor` | `com.dpi.extractor` | Extracts HTTP Host header |
| `DNSExtractor` | `com.dpi.extractor` | Extracts DNS query domain |

---

## Data Models

### PacketJob

`PacketJob` is the object passed between pipeline queues.

```mermaid
classDiagram
    class PacketJob {
        int packetId
        FiveTuple tuple
        byte[] data
        int payloadOffset
        int payloadLength
        int tcpFlags
        long tsSec
        long tsUsec
    }
```

### FiveTuple

`FiveTuple` identifies a network flow.

```mermaid
classDiagram
    class FiveTuple {
        int srcIp
        int dstIp
        int srcPort
        int dstPort
        int protocol
        reverse()
        equals(Object)
        hashCode()
        toString()
    }
```

### FlowEntry

`FlowEntry` stores FastPath-local state for one flow.

```mermaid
classDiagram
    class FlowEntry {
        FiveTuple tuple
        AppType appType
        String sni
        long packets
        long bytes
        boolean blocked
        boolean classified
    }
```

---

## Statistics and Reports

After processing finishes, the engine prints:

- total packets
- total bytes
- TCP packet count
- UDP packet count
- unsupported packet count
- malformed packet count
- forwarded packet count
- dropped or blocked packet count
- load balancer dispatch counts
- FastPath processed counts
- application breakdown
- detected domains or SNIs
- output file path

Example report shape:

```text
==============================================================
PROCESSING REPORT
==============================================================
Total Packets:            12345
Total Bytes:            9876543
TCP Packets:               9000
UDP Packets:               2500
Unsupported:                800
Malformed:                   45
Forwarded:                11000
Dropped/Blocked:           1345

Thread Statistics
-----------------
LB0 dispatched:            5700
LB1 dispatched:            5800
FP0 processed:             2800
FP1 processed:             2900

Application Breakdown
---------------------
Google              1200  9.7% #
YouTube              700  5.6% #

Detected Domains/SNIs
---------------------
- youtube.com -> YouTube
- github.com -> GitHub
```

---

## Build and Run

### Requirements

- Java 17 or newer
- A classic `.pcap` file
- Windows PowerShell, Command Prompt, Git Bash, or any terminal that can run `javac` and `java`

Check Java version:

```powershell
java --version
```

### Compile

Run from the project root:

```powershell
javac --release 17 -Xlint:all -sourcepath src -d out src/com/dpi/Main.java
```

This compiles the project into the `out/` directory.

### Show Help

```powershell
java -cp out com.dpi.Main --help
```

### Run Without Rules

```powershell
java -cp out com.dpi.Main "C:\Users\SHIVAM\Downloads\capture.pcap" ".\filtered-output.pcap"
```

### Run With Command-Line Rules

```powershell
java -cp out com.dpi.Main "C:\Users\SHIVAM\Downloads\capture.pcap" ".\blocked-output.pcap" --block-app YouTube --block-domain facebook --block-port 443
```

### Run With a Rules File

```powershell
java -cp out com.dpi.Main "C:\Users\SHIVAM\Downloads\capture.pcap" ".\blocked-output.pcap" --rules ".\rules\sample-rules.txt"
```

### Run With Custom Thread Counts

```powershell
java -cp out com.dpi.Main "C:\Users\SHIVAM\Downloads\capture.pcap" ".\output.pcap" --lbs 4 --fps 4
```

This creates:

```text
4 load balancer threads
4 FastPath threads per load balancer
16 total FastPath threads
```

---

## Command-Line Options

| Option | Value | Description |
| --- | --- | --- |
| `--block-ip` | IPv4 address | Blocks packets from the given source IP |
| `--block-app` | app name | Blocks traffic classified as that application |
| `--block-domain` | text/domain | Blocks traffic whose detected host/domain matches |
| `--block-port` | port number | Blocks packets with matching source or destination port |
| `--rules` | file path | Loads blocking rules from a file |
| `--lbs` | number | Sets load balancer thread count |
| `--fps` | number | Sets FastPath threads per load balancer |
| `--help` or `-h` | none | Prints usage information |

---

## Rules File Format

Sample file:

```text
[BLOCKED_IPS]
192.168.1.50

[BLOCKED_APPS]
YouTube

[BLOCKED_DOMAINS]
facebook

[BLOCKED_PORTS]
443
```

The included sample is located at:

```text
rules/sample-rules.txt
```

Supported sections:

| Section | Meaning |
| --- | --- |
| `[BLOCKED_IPS]` | Source IPv4 addresses to block |
| `[BLOCKED_APPS]` | Application labels to block |
| `[BLOCKED_DOMAINS]` | Hostname/domain text to block |
| `[BLOCKED_PORTS]` | Source or destination ports to block |

---

## Supported Protocols

| Layer | Supported | Details |
| --- | --- | --- |
| PCAP | Yes | Classic `.pcap`; little-endian and big-endian input detection |
| PCAPNG | No | Convert/export to classic `.pcap` first |
| Ethernet | Yes | Parses source MAC, destination MAC, EtherType |
| IPv4 | Yes | Parses version, header length, TTL, protocol, source/destination IP |
| IPv6 | No | Recognized by EtherType only |
| ARP | No | Recognized by EtherType only |
| TCP | Yes | Parses ports, sequence, acknowledgement, flags, payload |
| UDP | Yes | Parses ports and payload |
| HTTP | Partial | Extracts HTTP Host from unencrypted HTTP requests |
| TLS | Partial | Extracts SNI from TLS ClientHello when present in a packet |
| DNS | Partial | Extracts basic DNS query names |
| QUIC | Classification enum exists | No dedicated QUIC parser yet |

---

## Important Safety Notes

- Do not use the same file path for input and output.
- The engine blocks same-file input/output paths to avoid truncating the source capture.
- Do not commit real `.pcap` or `.pcapng` captures to GitHub.
- Use generated output files only for local analysis.
- Classic `.pcap` is supported; `.pcapng` is not supported.

---

## Design Highlights

### Dependency-Free Java

The entire analyzer uses standard Java APIs. There is no Maven, Gradle, Spring Boot, Docker, Redis, or external packet parsing library.

### Modular Packet Processing

Each responsibility has a dedicated package:

- `pcap` handles capture file I/O.
- `parser` handles packet decoding.
- `extractor` handles application-layer metadata extraction.
- `rules` handles blocking policy.
- `engine` handles threading, flow state, and pipeline orchestration.
- `types` contains shared data models.

### Flow-Aware Threading

The `FiveTuple` hash keeps packets from the same flow on the same FastPath worker. This keeps flow state local and reduces cross-thread coordination.

### Conservative Forwarding

Unsupported and unknown packets are forwarded by default unless an explicit rule blocks them. Malformed packets are counted separately.

---

## Limitations

Current limitations:

- Does not parse `.pcapng`.
- Does not fully parse IPv6.
- Does not reassemble TCP streams.
- TLS SNI extraction only works when the ClientHello is present in a single packet.
- Encrypted traffic cannot be decrypted.
- HTTP extraction only applies to unencrypted HTTP/1.x style requests.
- DNS parser handles simple query names and does not fully support compressed names in all cases.
- Application classification is hostname-pattern based, not machine-learning based.
- Rule matching happens on detected metadata; if metadata is absent, app/domain rules may not match.

---

## Future Enhancements

Possible improvements:

- Add `.pcapng` support.
- Add IPv6 parsing.
- Add TCP stream reassembly.
- Add QUIC Initial packet and SNI-like metadata parsing where possible.
- Add richer DNS parsing with compression support.
- Add JSON or CSV report output.
- Add unit tests with generated sample packets.
- Add benchmark mode for throughput measurement.
- Add a GUI dashboard for packet statistics.
- Add allow-list rules in addition to block-list rules.
- Add bidirectional flow normalization.

---

## Quick Demo Commands

Compile:

```powershell
javac --release 17 -Xlint:all -sourcepath src -d out src/com/dpi/Main.java
```

Run:

```powershell
java -cp out com.dpi.Main "C:\Users\SHIVAM\Downloads\capture.pcap" ".\filtered-output.pcap"
```

Run with rules:

```powershell
java -cp out com.dpi.Main "C:\Users\SHIVAM\Downloads\capture.pcap" ".\blocked-output.pcap" --rules ".\rules\sample-rules.txt"
```

Show help:

```powershell
java -cp out com.dpi.Main --help
```

---

## Final Summary

This project demonstrates a complete Java-based packet analysis pipeline:

```text
PCAP input
  -> packet decoding
  -> flow hashing
  -> multi-threaded DPI
  -> app/domain extraction
  -> rule-based filtering
  -> PCAP output
  -> processing report
```

It is a strong systems, networking, and cybersecurity project because it combines binary file parsing, network protocol parsing, flow tracking, concurrency, filtering logic, and practical command-line usability in one clean Java codebase.
