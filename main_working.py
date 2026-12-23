#!/usr/bin/env python3
"""Single-threaded DPI engine (port of src/main_working.cpp)."""

import sys
from collections import Counter
from dataclasses import dataclass

from dpi.basic_rules import BlockingRules
from dpi.compat import err, init_process, out
from dpi.dpi_types import (AppType, FiveTuple, app_type_to_string, parse_ip,
                           sni_to_app_type)
from dpi.packet_parser import PacketParser
from dpi.pcap_reader import PcapReader, PcapWriter
from dpi.sni_extractor import HTTPHostExtractor, SNIExtractor
from dpi.compat import check_paths, check_threads


@dataclass
class Flow:
    tuple: FiveTuple
    app_type: AppType = AppType.UNKNOWN
    sni: str = ""
    packets: int = 0
    bytes: int = 0
    blocked: bool = False


def tcp_payload(data):
    """TCP payload of an Ethernet/IPv4 frame, or None if there is none."""
    offset = 14 + (data[14] & 0x0F) * 4
    if offset + 12 >= len(data):
        return None
    offset += (data[offset + 12] >> 4) * 4
    return data[offset:] if offset < len(data) else None


def print_usage(program):
    out(f"""
DPI Engine - Deep Packet Inspection System
==========================================

Usage: {program} <input.pcap> <output.pcap> [options]

Options:
  --block-ip <ip>        Block traffic from source IP
  --block-app <app>      Block application (YouTube, Facebook, etc.)
  --block-domain <dom>   Block domain (substring match)

Example:
  {program} capture.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50""")


def main(argv):
    if len(argv) < 3:
        print_usage(argv[0])
        return 1

    input_file, output_file = argv[1], argv[2]
    check_paths=(input_file, output_file)
    rules = BlockingRules()

    options = {"--block-ip": rules.block_ip,
               "--block-app": rules.block_app,
               "--block-domain": rules.block_domain}
    i = 3
    while i < len(argv):
        if argv[i] in options and i + 1 < len(argv):
            options[argv[i]](argv[i + 1])
            i += 1
        i += 1

    out()
    out("╔══════════════════════════════════════════════════════════════╗")
    out("║                    DPI ENGINE v1.0                            ║")
    out("╚══════════════════════════════════════════════════════════════╝\n")

    reader = PcapReader()
    if not reader.open(input_file):
        return 1
    try:
        output = PcapWriter(output_file)
    except (OSError, ValueError):
        err("Error: Cannot open output file")
        return 1
    output.write_header(reader.global_header)

    flows = {}
    total_packets = forwarded = dropped = 0
    app_stats = Counter()

    out("[DPI] Processing packets...")

    while True:
        raw = reader.read_next_packet()
        if raw is None:
            break
        total_packets += 1

        parsed = PacketParser.parse(raw)
        if parsed is None:
            continue
        if not parsed.has_ip or not (parsed.has_tcp or parsed.has_udp):
            continue

        key = FiveTuple(parse_ip(parsed.src_ip), parse_ip(parsed.dest_ip),
                        parsed.src_port, parsed.dest_port, parsed.protocol)
        flow = flows.get(key)
        if flow is None:
            flow = flows[key] = Flow(key)
        flow.packets += 1
        flow.bytes += len(raw.data)

        # Try SNI extraction - even for flows already marked as generic HTTPS
        if (flow.app_type in (AppType.UNKNOWN, AppType.HTTPS) and not flow.sni
                and parsed.has_tcp and parsed.dest_port == 443):
            payload = tcp_payload(raw.data)
            if payload is not None and len(payload) > 5:
                sni = SNIExtractor.extract(payload)
                if sni is not None:
                    flow.sni = sni
                    flow.app_type = sni_to_app_type(sni)

        # HTTP Host extraction
        if (flow.app_type in (AppType.UNKNOWN, AppType.HTTP) and not flow.sni
                and parsed.has_tcp and parsed.dest_port == 80):
            payload = tcp_payload(raw.data)
            if payload is not None:
                host = HTTPHostExtractor.extract(payload)
                if host is not None:
                    flow.sni = host
                    flow.app_type = sni_to_app_type(host)

        # DNS classification
        if flow.app_type == AppType.UNKNOWN and 53 in (parsed.dest_port, parsed.src_port):
            flow.app_type = AppType.DNS

        # Port-based fallback
        if flow.app_type == AppType.UNKNOWN:
            if parsed.dest_port == 443:
                flow.app_type = AppType.HTTPS
            elif parsed.dest_port == 80:
                flow.app_type = AppType.HTTP

        # Check blocking rules
        if not flow.blocked:
            flow.blocked = rules.is_blocked(key.src_ip, flow.app_type, flow.sni)
            if flow.blocked:
                detail = f": {flow.sni}" if flow.sni else ""
                out(f"[BLOCKED] {parsed.src_ip} -> {parsed.dest_ip}"
                    f" ({app_type_to_string(flow.app_type)}{detail})")

        app_stats[flow.app_type] += 1

        if flow.blocked:
            dropped += 1
        else:
            forwarded += 1
            output.write_packet(raw.header.ts_sec, raw.header.ts_usec, raw.data)

    reader.close()
    output.close()

    out()
    out("╔══════════════════════════════════════════════════════════════╗")
    out("║                      PROCESSING REPORT                       ║")
    out("╠══════════════════════════════════════════════════════════════╣")
    out(f"║ Total Packets:      {total_packets:>10}                             ║")
    out(f"║ Forwarded:          {forwarded:>10}                             ║")
    out(f"║ Dropped:            {dropped:>10}                             ║")
    out(f"║ Active Flows:       {len(flows):>10}                             ║")
    out("╠══════════════════════════════════════════════════════════════╣")
    out("║                    APPLICATION BREAKDOWN                     ║")
    out("╠══════════════════════════════════════════════════════════════╣")

    for app, count in app_stats.most_common():  # sorted by count
        pct = 100.0 * count / total_packets
        bar = "#" * int(pct / 5)
        out(f"║ {app_type_to_string(app):<15}{count:>8} {pct:>5.1f}% {bar:<20}  ║")

    out("╚══════════════════════════════════════════════════════════════╝")

    out("\n[Detected Applications/Domains]")
    unique_snis = {flow.sni: flow.app_type for flow in flows.values() if flow.sni}
    for sni, app in unique_snis.items():
        out(f"  - {sni} -> {app_type_to_string(app)}")

    out(f"\nOutput written to: {output_file}")
    return 0


if __name__ == "__main__":
    init_process()
    sys.exit(main(sys.argv))
