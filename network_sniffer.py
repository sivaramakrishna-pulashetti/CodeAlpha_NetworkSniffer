#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════╗
║        CodeAlpha Cyber Security Internship — Task 1                  ║
║              Basic Network Sniffer  |  sniffer.py                    ║
║                                                                      ║
║  Author  : CodeAlpha Intern                                          ║
║  Version : 1.0.0                                                     ║
║  Python  : 3.8+                                                      ║
║  License : MIT (educational use)                                     ║
╚══════════════════════════════════════════════════════════════════════╝

DESCRIPTION
-----------
A beginner-friendly, modular network packet sniffer built with Scapy.
Captures live traffic, dissects each packet layer by layer, and prints
human-readable details: IPs, ports, protocol, flags, payload preview,
and more.

ETHICS NOTICE
-------------
This tool must ONLY be used on networks and systems you own, administer,
or have explicit written permission to monitor. Unauthorized packet
sniffing is illegal in most jurisdictions. This script is a learning lab
tool — NOT for surveillance or attack purposes.
"""

# ── Standard library ──────────────────────────────────────────────────
import argparse
import sys
import os
from collections import defaultdict
from datetime import datetime

# ── Third-party ───────────────────────────────────────────────────────
try:
    from scapy.all import (
        sniff, wrpcap, IP, TCP, UDP, ICMP, Ether,
        get_if_list, conf
    )
    from scapy.layers.dns import DNS
except ImportError:
    print("[ERROR] Scapy is not installed. Run: pip install scapy")
    sys.exit(1)


# ══════════════════════════════════════════════════════════════════════
#  CONSTANTS & PROTOCOL MAP
# ══════════════════════════════════════════════════════════════════════

VERSION = "1.0.0"

# Map IP protocol numbers → friendly names
PROTO_MAP = {
    1:  "ICMP",
    6:  "TCP",
    17: "UDP",
    41: "IPv6",
    47: "GRE",
    58: "ICMPv6",
    89: "OSPF",
}

# TCP flag bit meanings
TCP_FLAGS = {
    "F": "FIN",
    "S": "SYN",
    "R": "RST",
    "P": "PSH",
    "A": "ACK",
    "U": "URG",
    "E": "ECE",
    "C": "CWR",
}

# ICMP type → human label
ICMP_TYPES = {
    0:  "Echo Reply",
    3:  "Destination Unreachable",
    5:  "Redirect",
    8:  "Echo Request (Ping)",
    11: "Time Exceeded",
    12: "Parameter Problem",
}

SEPARATOR = "─" * 70
DOUBLE_SEP = "═" * 70


# ══════════════════════════════════════════════════════════════════════
#  STATISTICS TRACKER
# ══════════════════════════════════════════════════════════════════════

class PacketStats:
    """Accumulates per-run statistics for a summary report."""

    def __init__(self):
        self.total = 0
        self.protocol_counts = defaultdict(int)
        self.src_ip_counts = defaultdict(int)
        self.dst_ip_counts = defaultdict(int)
        self.total_bytes = 0
        self.start_time = datetime.now()

    def record(self, pkt):
        """Update stats from a captured packet."""
        self.total += 1
        self.total_bytes += len(pkt)

        if pkt.haslayer(IP):
            proto = PROTO_MAP.get(pkt[IP].proto, f"Proto-{pkt[IP].proto}")
            self.protocol_counts[proto] += 1
            self.src_ip_counts[pkt[IP].src] += 1
            self.dst_ip_counts[pkt[IP].dst] += 1
        else:
            self.protocol_counts["Non-IP"] += 1

    def print_summary(self):
        """Pretty-print a statistics summary after capture ends."""
        elapsed = (datetime.now() - self.start_time).total_seconds()
        print(f"\n{DOUBLE_SEP}")
        print("  📊  CAPTURE SUMMARY")
        print(DOUBLE_SEP)
        print(f"  {'Duration':<28} {elapsed:.1f} seconds")
        print(f"  {'Total packets captured':<28} {self.total}")
        print(f"  {'Total bytes captured':<28} {self.total_bytes:,}")
        avg = (self.total_bytes / elapsed) if elapsed > 0 else 0
        print(f"  {'Avg throughput':<28} {avg:,.0f} bytes/sec")

        print(f"\n  Protocol Breakdown:")
        for proto, count in sorted(self.protocol_counts.items(),
                                   key=lambda x: -x[1]):
            bar = "█" * min(count, 30)
            print(f"    {proto:<12} {count:>5}  {bar}")

        if self.src_ip_counts:
            print(f"\n  Top 5 Source IPs:")
            top_src = sorted(self.src_ip_counts.items(),
                             key=lambda x: -x[1])[:5]
            for ip, cnt in top_src:
                print(f"    {ip:<20} {cnt:>5} packets")

        print(DOUBLE_SEP)


# ══════════════════════════════════════════════════════════════════════
#  HELPER FUNCTIONS
# ══════════════════════════════════════════════════════════════════════

def get_protocol_name(pkt) -> str:
    """Return a human-readable protocol name for the packet."""
    if pkt.haslayer(TCP):
        return "TCP"
    if pkt.haslayer(UDP):
        return "UDP"
    if pkt.haslayer(ICMP):
        return "ICMP"
    if pkt.haslayer(DNS):
        return "DNS"
    if pkt.haslayer(IP):
        return PROTO_MAP.get(pkt[IP].proto, f"IP/{pkt[IP].proto}")
    return "Non-IP"


def decode_tcp_flags(flags_int) -> str:
    """Convert Scapy TCP flags integer → readable string like 'SYN ACK'."""
    flag_str = str(flags_int)  # e.g. 'SA', 'S', 'FA'
    expanded = [TCP_FLAGS.get(f, f) for f in flag_str]
    return " | ".join(expanded) if expanded else "None"


def extract_payload_preview(pkt, max_bytes: int = 64) -> str:
    """
    Return a truncated, printable ASCII preview of the packet payload.
    Non-printable bytes are replaced with a dot (.) for readability.
    """
    # Try to get the innermost payload (application data)
    payload = bytes(pkt)[-max_bytes:]
    if not payload:
        return "N/A (empty payload)"

    # Replace non-printable bytes with '.'
    printable = "".join(
        chr(b) if 32 <= b < 127 else "." for b in payload
    )
    suffix = " …" if len(bytes(pkt)) > max_bytes else ""
    return f"{printable}{suffix}"


def get_layer_names(pkt) -> str:
    """Return a slash-separated chain of layer names present in packet."""
    layers = []
    current = pkt
    while current:
        layer_name = current.__class__.__name__
        if layer_name == "NoPayload":
            break
        layers.append(layer_name)
        current = current.payload
    return " → ".join(layers) if layers else "Unknown"


def format_icmp_info(pkt) -> tuple:
    """Return (icmp_type_str, icmp_code) or ('N/A', 'N/A')."""
    if pkt.haslayer(ICMP):
        itype = pkt[ICMP].type
        icode = pkt[ICMP].code
        type_label = ICMP_TYPES.get(itype, f"Type-{itype}")
        return f"{itype} ({type_label})", str(icode)
    return "N/A", "N/A"


# ══════════════════════════════════════════════════════════════════════
#  PACKET FORMATTER
# ══════════════════════════════════════════════════════════════════════

def format_packet(pkt, pkt_number: int, verbose: bool = False) -> str:
    """
    Build and return a formatted, human-readable string for one packet.

    Parameters
    ----------
    pkt        : Scapy packet object
    pkt_number : Sequential capture number (1-based)
    verbose    : If True, include extra detail like raw hex summary

    Returns
    -------
    str  : Multi-line formatted packet info block
    """
    lines = [SEPARATOR]

    # ── Header ──────────────────────────────────────────────────────
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    protocol  = get_protocol_name(pkt)
    pkt_len   = len(pkt)

    lines.append(
        f"  📦 Packet #{pkt_number:<5}  "
        f"[{timestamp}]  "
        f"Protocol: {protocol:<8}  "
        f"Size: {pkt_len} bytes"
    )
    lines.append(SEPARATOR)

    # ── IP Layer ────────────────────────────────────────────────────
    if pkt.haslayer(IP):
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        ttl    = pkt[IP].ttl
        ip_ver = pkt[IP].version
        lines.append(f"  {'Layer':<22} IP (version {ip_ver})")
        lines.append(f"  {'Source IP':<22} {src_ip}")
        lines.append(f"  {'Destination IP':<22} {dst_ip}")
        lines.append(f"  {'TTL':<22} {ttl}")
    else:
        lines.append(f"  {'Source IP':<22} N/A (No IP layer)")
        lines.append(f"  {'Destination IP':<22} N/A")

    # ── Transport Layer: TCP ─────────────────────────────────────────
    if pkt.haslayer(TCP):
        tcp      = pkt[TCP]
        flags_hr = decode_tcp_flags(tcp.flags)
        lines.append(f"  {'Source Port':<22} {tcp.sport}")
        lines.append(f"  {'Destination Port':<22} {tcp.dport}")
        lines.append(f"  {'TCP Flags':<22} {flags_hr}")
        lines.append(f"  {'Sequence No.':<22} {tcp.seq}")
        lines.append(f"  {'Ack No.':<22} {tcp.ack}")
        lines.append(f"  {'Window Size':<22} {tcp.window}")

    # ── Transport Layer: UDP ─────────────────────────────────────────
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        lines.append(f"  {'Source Port':<22} {udp.sport}")
        lines.append(f"  {'Destination Port':<22} {udp.dport}")
        lines.append(f"  {'UDP Length':<22} {udp.len} bytes")

    # ── Network Layer: ICMP ──────────────────────────────────────────
    if pkt.haslayer(ICMP):
        icmp_type, icmp_code = format_icmp_info(pkt)
        lines.append(f"  {'ICMP Type':<22} {icmp_type}")
        lines.append(f"  {'ICMP Code':<22} {icmp_code}")

    # ── No known transport layer ─────────────────────────────────────
    if not (pkt.haslayer(TCP) or pkt.haslayer(UDP) or pkt.haslayer(ICMP)):
        lines.append(f"  {'Source Port':<22} N/A")
        lines.append(f"  {'Destination Port':<22} N/A")
        lines.append(f"  {'TCP Flags':<22} N/A")
        lines.append(f"  {'ICMP Type/Code':<22} N/A")

    # ── Layers present ───────────────────────────────────────────────
    lines.append(f"  {'Layers':<22} {get_layer_names(pkt)}")

    # ── Payload Preview ──────────────────────────────────────────────
    preview = extract_payload_preview(pkt)
    lines.append(f"  {'Payload Preview':<22} {preview}")

    # ── Scapy Summary ────────────────────────────────────────────────
    lines.append(f"  {'Scapy Summary':<22} {pkt.summary()}")

    # ── Verbose: extra raw info ──────────────────────────────────────
    if verbose:
        lines.append(f"  {'Packet Length':<22} {pkt_len} bytes")
        # Hex dump first 32 bytes
        raw = bytes(pkt)[:32]
        hex_str = " ".join(f"{b:02X}" for b in raw)
        lines.append(f"  {'Hex (first 32 B)':<22} {hex_str}")

    return "\n".join(lines)


# ══════════════════════════════════════════════════════════════════════
#  PACKET CALLBACK
# ══════════════════════════════════════════════════════════════════════

# Use a mutable container so the callback can update the counter
_state = {"count": 0, "packets": [], "stats": None, "verbose": False}


def packet_callback(pkt):
    """
    Called by Scapy for every captured packet.
    Formats and prints it, then records statistics.
    """
    _state["count"] += 1
    _state["packets"].append(pkt)

    output = format_packet(pkt, _state["count"], verbose=_state["verbose"])
    print(output)

    if _state["stats"]:
        _state["stats"].record(pkt)


# ══════════════════════════════════════════════════════════════════════
#  CLI ARGUMENT PARSER
# ══════════════════════════════════════════════════════════════════════

def build_arg_parser() -> argparse.ArgumentParser:
    """Define and return the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="sniffer.py",
        description=(
            "CodeAlpha Task 1 — Basic Network Sniffer\n"
            "Capture and analyze live network packets for educational purposes.\n\n"
            "⚠  ETHICS: Only use on networks you own or have permission to monitor."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sudo python3 sniffer.py --count 20 --filter tcp\n"
            "  sudo python3 sniffer.py --timeout 15 --iface eth0\n"
            "  sudo python3 sniffer.py --count 50 --output capture.pcap --verbose\n"
            "  sudo python3 sniffer.py --filter 'tcp or udp' --count 30\n"
        ),
    )

    parser.add_argument(
        "--count", "-c",
        type=int, default=0,
        help="Number of packets to capture (0 = unlimited, Ctrl+C to stop)."
    )
    parser.add_argument(
        "--timeout", "-t",
        type=float, default=None,
        help="Stop capture after this many seconds."
    )
    parser.add_argument(
        "--iface", "-i",
        type=str, default=None,
        help="Network interface to listen on (e.g. eth0, wlan0). Default: auto."
    )
    parser.add_argument(
        "--filter", "-f",
        type=str, default=None,
        dest="bpf_filter",
        help="BPF filter expression (e.g. 'tcp', 'udp', 'icmp', 'port 80')."
    )
    parser.add_argument(
        "--output", "-o",
        type=str, default=None,
        help="Save captured packets to a .pcap file."
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Show additional packet detail (hex dump, raw length, etc.)."
    )
    parser.add_argument(
        "--list-ifaces",
        action="store_true",
        help="List all available network interfaces and exit."
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {VERSION}"
    )
    return parser


# ══════════════════════════════════════════════════════════════════════
#  STARTUP BANNER
# ══════════════════════════════════════════════════════════════════════

def print_banner(args):
    """Print a startup banner with capture configuration."""
    print(DOUBLE_SEP)
    print("  🔬  CodeAlpha Cyber Security Internship")
    print("       Task 1 — Basic Network Sniffer")
    print(f"       Version {VERSION}")
    print(DOUBLE_SEP)
    print(f"  {'Interface':<20} {args.iface or 'auto-detect'}")
    print(f"  {'BPF Filter':<20} {args.bpf_filter or 'none (all traffic)'}")
    count_label = str(args.count) if args.count else "unlimited (Ctrl+C to stop)"
    print(f"  {'Packet Limit':<20} {count_label}")
    timeout_label = f"{args.timeout}s" if args.timeout else "none"
    print(f"  {'Timeout':<20} {timeout_label}")
    print(f"  {'Save to .pcap':<20} {args.output or 'no'}")
    print(f"  {'Verbose mode':<20} {'yes' if args.verbose else 'no'}")
    print(DOUBLE_SEP)
    print("  ⚠  ETHICS REMINDER: Only capture traffic on networks")
    print("     you own or have explicit permission to monitor.")
    print(DOUBLE_SEP)
    print(f"  🚀  Starting capture at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(DOUBLE_SEP + "\n")


# ══════════════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════════════

def main():
    parser = build_arg_parser()
    args   = parser.parse_args()

    # ── List interfaces and exit ─────────────────────────────────────
    if args.list_ifaces:
        print("Available network interfaces:")
        for iface in get_if_list():
            print(f"  • {iface}")
        sys.exit(0)

    # ── Root / admin privilege check ─────────────────────────────────
    if os.name != "nt" and os.geteuid() != 0:
        print("[WARNING] Packet sniffing typically requires root (sudo) on Linux/macOS.")
        print("          Re-run with: sudo python3 sniffer.py ...\n")

    # ── Initialise shared state ──────────────────────────────────────
    stats = PacketStats()
    _state["stats"]   = stats
    _state["verbose"] = args.verbose
    _state["count"]   = 0
    _state["packets"] = []

    # ── Print startup banner ─────────────────────────────────────────
    print_banner(args)

    # ── Begin capture ────────────────────────────────────────────────
    try:
        sniff(
            iface=args.iface,
            filter=args.bpf_filter,
            count=args.count,          # 0 means unlimited in Scapy
            timeout=args.timeout,
            prn=packet_callback,
            store=False,               # Don't store in memory (we do it manually)
        )
    except PermissionError:
        print("\n[ERROR] Permission denied. Run with sudo (Linux/macOS) or as Administrator (Windows).")
        sys.exit(1)
    except OSError as e:
        print(f"\n[ERROR] Interface error: {e}")
        print("        Use --list-ifaces to see available interfaces.")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n\n[INFO] Capture interrupted by user (Ctrl+C).")

    # ── Save to pcap ─────────────────────────────────────────────────
    if args.output and _state["packets"]:
        try:
            wrpcap(args.output, _state["packets"])
            print(f"\n[INFO] Saved {len(_state['packets'])} packets → {args.output}")
        except Exception as e:
            print(f"\n[ERROR] Failed to save pcap: {e}")

    # ── Print statistics summary ─────────────────────────────────────
    stats.print_summary()

    if _state["count"] == 0:
        print("\n  ℹ  No packets were captured. Check your interface and filter.")

    print("\n[DONE] Sniffer session complete.\n")


# ── Entry point ───────────────────────────────────────────────────────
if __name__ == "__main__":
    main()
