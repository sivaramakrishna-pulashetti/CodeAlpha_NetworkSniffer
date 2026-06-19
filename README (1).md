# CodeAlpha Task 1 — Basic Network Sniffer

> **CodeAlpha Cyber Security Internship · Task 1**
> A beginner-friendly Python network packet sniffer built with Scapy.

---

## Table of Contents
1. [Project Overview](#project-overview)
2. [What is a Packet?](#what-is-a-packet)
3. [Why Packet Sniffing Matters](#why-packet-sniffing-matters)
4. [Features](#features)
5. [Requirements](#requirements)
6. [Installation](#installation)
7. [Usage](#usage)
8. [Command-Line Arguments](#command-line-arguments)
9. [Sample Output](#sample-output)
10. [Packet Field Explanations](#packet-field-explanations)
11. [Understanding Protocols](#understanding-protocols)
12. [Troubleshooting](#troubleshooting)
13. [Ethics & Legal Disclaimer](#ethics--legal-disclaimer)

---

## Project Overview

This is **Task 1** of the **CodeAlpha Cyber Security Internship**. It demonstrates how to build a live network traffic analyzer using Python and the Scapy library.

By running this sniffer you can:
- Watch real packets flow through your network in real time
- See how packets are organized into layers (Ethernet → IP → TCP/UDP/ICMP)
- Understand source and destination communication between hosts
- Learn how protocols like TCP, UDP, and ICMP work at the packet level
- Save captures as `.pcap` files for Wireshark analysis

---

## What is a Packet?

When computers communicate over a network, data is broken into small chunks called **packets**. Each packet contains:

| Part | Description |
|------|-------------|
| **Header** | Control info — source IP, destination IP, protocol, ports, flags |
| **Payload** | The actual data being transported (web page content, DNS query, etc.) |

Packets travel from source to destination through routers and are reassembled at the other end. A sniffer intercepts these packets at your local network interface so you can inspect them.

---

## Why Packet Sniffing Matters

Packet analysis is a fundamental cybersecurity skill used for:

- **Network Monitoring** — detect unusual traffic or suspicious hosts
- **Intrusion Detection** — identify port scans, SYN floods, unauthorized connections
- **Protocol Analysis** — understand how applications communicate
- **Incident Response** — reconstruct what happened during a security event
- **Penetration Testing** — authorized testers use sniffers to verify encryption and map network behavior
- **Learning** — the best hands-on way to understand the TCP/IP model

---

## Features

- Live packet capture from any network interface
- Protocol detection: TCP, UDP, ICMP, DNS, and other IP protocols
- Layer-by-layer dissection: Ethernet → IP → TCP/UDP/ICMP
- TCP flag decoding: SYN, ACK, FIN, RST, PSH, URG
- ICMP type/code labeling: Echo Request, Echo Reply, Destination Unreachable
- Payload preview: safe truncated ASCII preview of packet content
- Packet statistics summary: protocol counts, top source IPs, throughput
- BPF filter support: tcp, udp, icmp, port 80, custom expressions
- Configurable packet count and timeout
- Interface selection or auto-detect
- Save to .pcap for Wireshark analysis
- Verbose mode with hex dump
- Graceful error handling: missing layers shown as N/A, never crashes
- Beginner-friendly formatted output

---

## Requirements

| Requirement | Detail |
|---|---|
| Python | 3.8 or higher |
| Scapy | 2.5.0+ |
| OS | Linux, macOS, or Windows |
| Privileges | root/sudo on Linux/macOS — Administrator on Windows |
| Npcap | Windows only — download from https://npcap.com |

---

## Installation

### 1. Clone the repository
```bash
git clone https://github.com/YOUR_USERNAME/CodeAlpha_NetworkSniffer.git
cd CodeAlpha_NetworkSniffer
```

### 2. Install Python dependencies
```bash
pip install -r requirements.txt
```

### 3. Windows only — Install Npcap
Download and install from: https://npcap.com
During installation check: **"Install Npcap in WinPcap API-compatible mode"**

### 4. Linux only — Install libpcap
```bash
sudo apt update && sudo apt install libpcap-dev
```

---

## Usage

> **Windows:** Always run Command Prompt as Administrator
> **Linux/macOS:** Always prefix with `sudo`

### Capture 20 packets
```bash
python sniffer.py --count 20
```

### Capture TCP/UDP traffic for 15 seconds
```bash
python sniffer.py --timeout 15 --filter "tcp or udp"
```

### Capture on a specific interface
```bash
python sniffer.py --count 10 --iface "Wi-Fi"
```

### Save capture to PCAP file
```bash
python sniffer.py --count 50 --output capture.pcap
```

### Capture ICMP (ping) traffic with verbose output
```bash
python sniffer.py --filter icmp --count 10 --verbose
```

### List available network interfaces
```bash
python sniffer.py --list-ifaces
```

---

## Command-Line Arguments

| Argument | Short | Default | Description |
|---|---|---|---|
| `--count` | `-c` | 0 (unlimited) | Max packets to capture |
| `--timeout` | `-t` | None | Stop after N seconds |
| `--iface` | `-i` | auto | Network interface name |
| `--filter` | `-f` | None | BPF filter expression |
| `--output` | `-o` | None | Save to .pcap file |
| `--verbose` | `-v` | False | Show hex dump and extra info |
| `--list-ifaces` | — | — | Print all interfaces and exit |
| `--version` | — | — | Show version and exit |

---

## Sample Output

```
======================================================================
  CodeAlpha Cyber Security Internship
  Task 1 - Basic Network Sniffer  |  Version 1.0.0
======================================================================
  Interface            auto-detect
  BPF Filter           tcp
  Packet Limit         5
======================================================================
  Starting capture at 2025-07-15 14:32:01
======================================================================

----------------------------------------------------------------------
  Packet #1     [2025-07-15 14:32:01.843]  Protocol: TCP   Size: 74 bytes
----------------------------------------------------------------------
  Layer                  IP (version 4)
  Source IP              192.168.1.105
  Destination IP         142.250.185.78
  TTL                    64
  Source Port            52341
  Destination Port       443
  TCP Flags              SYN
  Sequence No.           3842019021
  Ack No.                0
  Window Size            64240
  Layers                 Ether -> IP -> TCP
  Payload Preview        N/A (empty payload)
  Scapy Summary          Ether / IP / TCP 192.168.1.105:52341 > 142.250.185.78:https S
```

See `sample_output.txt` for a full multi-packet example with annotations.

---

## Packet Field Explanations

| Field | Meaning |
|---|---|
| **Packet #** | Sequential capture number for this session |
| **Timestamp** | Exact time the packet was captured |
| **Protocol** | Highest-level recognized protocol (TCP, UDP, ICMP) |
| **Size** | Total packet size in bytes including all headers |
| **Source IP** | IP address of the sender |
| **Destination IP** | IP address of the receiver |
| **TTL** | Time To Live — decremented at each router hop; prevents infinite loops |
| **Source Port** | Port number used by the sending application |
| **Destination Port** | Port of the target service (80=HTTP, 443=HTTPS, 53=DNS, 22=SSH) |
| **TCP Flags** | SYN=connect, ACK=acknowledge, FIN=close, RST=reset, PSH=push data |
| **Sequence No.** | TCP byte stream position of the first byte in this segment |
| **Ack No.** | Next expected byte number from the other side |
| **Window Size** | Bytes the receiver can accept without acknowledgment |
| **ICMP Type** | Category of ICMP message (8=Ping request, 0=Ping reply) |
| **ICMP Code** | Sub-classification within the ICMP type |
| **Layers** | Layer chain present: Ether -> IP -> TCP |
| **Payload Preview** | First 64 bytes as printable ASCII (binary data shown as dots) |
| **Scapy Summary** | Scapy's own one-line packet description |

---

## Understanding Protocols

### IP — Internet Protocol
IP handles addressing and routing. Every packet carries source and destination IP addresses. IP does not guarantee delivery or order — that is TCP's job.

### TCP — Transmission Control Protocol
TCP is connection-oriented. Before data flows, a 3-way handshake occurs:
1. Client sends **SYN**
2. Server replies **SYN-ACK**
3. Client confirms with **ACK**

TCP guarantees reliable ordered delivery. Used by HTTP, HTTPS, SSH, FTP.

### UDP — User Datagram Protocol
UDP is connectionless — it sends packets without a handshake. Faster than TCP but no delivery guarantee. Used by DNS, VoIP, video streaming, online games.

### ICMP — Internet Control Message Protocol
ICMP carries control and error messages. The classic example is `ping` which sends an ICMP Echo Request (type 8) and expects an Echo Reply (type 0).

---

## Troubleshooting

| Problem | Solution |
|---|---|
| `PermissionError` | Run as Administrator (Windows) or with sudo (Linux/macOS) |
| `ModuleNotFoundError: scapy` | Run `pip install scapy` |
| `OSError: No such device` | Wrong interface name — run `--list-ifaces` |
| No packets captured | Generate traffic (open a browser or run `ping google.com`) |
| Npcap error on Windows | Reinstall Npcap with WinPcap compatibility mode checked |
| libpcap not found (Linux) | Run `sudo apt install libpcap-dev` |
| Payload shows dots | Normal — binary/encrypted data is displayed as dots |
| Interface name has spaces | Wrap it in quotes: `--iface "Wi-Fi"` |

---

## Ethics & Legal Disclaimer

```
================================================================
                  IMPORTANT ETHICS NOTICE
================================================================

  Packet sniffing MUST ONLY be performed on:
    - Networks you personally own
    - Networks you administer with authority
    - Networks where you have EXPLICIT written permission

  Unauthorized interception of network traffic is ILLEGAL
  under laws including:
    - Computer Fraud and Abuse Act (USA)
    - Computer Misuse Act (UK)
    - IT Act 2000 (India)
    - GDPR data interception provisions (EU)

  This tool is a LEARNING LAB INSTRUMENT only.
  It is NOT for spying, credential theft, or surveillance.

  The author and CodeAlpha bear no responsibility for misuse.
================================================================
```

Safe environments for practice:
- Your own home network
- A dedicated lab VM with host-only networking
- Authorized platforms like TryHackMe or HackTheBox

---

## Project Structure

```
CodeAlpha_NetworkSniffer/
├── sniffer.py          # Main executable script
├── requirements.txt    # Python dependencies
├── README.md           # This documentation file
└── sample_output.txt   # Example terminal output with annotations
```

---

*CodeAlpha Cyber Security Internship — Task 1 | Built with Python & Scapy*
