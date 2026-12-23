#!/usr/bin/env python3
"""Packet Analyzer: print every packet of a capture (port of src/main.cpp)."""

import sys
import time

from dpi.compat import err, init_process, out, stoi
from dpi.packet_parser import EtherType, PacketParser
from dpi.pcap_reader import PcapReader


def print_packet_summary(pkt, packet_num):
    when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(pkt.timestamp_sec))
    out(f"\n========== Packet #{packet_num} ==========")
    out(f"Time: {when}.{pkt.timestamp_usec:06d}")

    out("\n[Ethernet]")
    out(f"  Source MAC:      {pkt.src_mac}")
    out(f"  Destination MAC: {pkt.dest_mac}")
    names = {EtherType.IPv4: " (IPv4)", EtherType.IPv6: " (IPv6)", EtherType.ARP: " (ARP)"}
    out(f"  EtherType:       0x{pkt.ether_type:04x}{names.get(pkt.ether_type, '')}")

    if pkt.has_ip:
        out(f"\n[IPv{pkt.ip_version}]")
        out(f"  Source IP:      {pkt.src_ip}")
        out(f"  Destination IP: {pkt.dest_ip}")
        out(f"  Protocol:       {PacketParser.protocol_to_string(pkt.protocol)}")
        out(f"  TTL:            {pkt.ttl}")

    if pkt.has_tcp:
        out("\n[TCP]")
        out(f"  Source Port:      {pkt.src_port}")
        out(f"  Destination Port: {pkt.dest_port}")
        out(f"  Sequence Number:  {pkt.seq_number}")
        out(f"  Ack Number:       {pkt.ack_number}")
        out(f"  Flags:            {PacketParser.tcp_flags_to_string(pkt.tcp_flags)}")

    if pkt.has_udp:
        out("\n[UDP]")
        out(f"  Source Port:      {pkt.src_port}")
        out(f"  Destination Port: {pkt.dest_port}")

    if pkt.payload_length > 0:
        out("\n[Payload]")
        out(f"  Length: {pkt.payload_length} bytes")
        preview = "".join(f"{byte:02x} " for byte in pkt.payload_data[:32])
        out(f"  Preview: {preview}{'...' if pkt.payload_length > 32 else ''}")


def print_usage(program):
    out(f"Usage: {program} <pcap_file> [max_packets]")
    out("\nArguments:")
    out("  pcap_file   - Path to a .pcap file captured by Wireshark")
    out("  max_packets - (Optional) Maximum number of packets to display")
    out("\nExample:")
    out(f"  {program} capture.pcap")
    out(f"  {program} capture.pcap 10")


def main(argv):
    out("====================================")
    out("     Packet Analyzer v1.0")
    out("====================================\n")

    if len(argv) < 2:
        print_usage(argv[0])
        return 1

    filename = argv[1]
    max_packets = stoi(argv[2]) if len(argv) >= 3 else -1  # -1: no limit

    reader = PcapReader()
    if not reader.open(filename):
        return 1

    out("\n--- Reading packets ---")
    packet_count = 0
    parse_errors = 0

    while True:
        raw = reader.read_next_packet()
        if raw is None:
            break
        packet_count += 1
        parsed = PacketParser.parse(raw)
        if parsed is not None:
            print_packet_summary(parsed, packet_count)
        else:
            err(f"Warning: Failed to parse packet #{packet_count}")
            parse_errors += 1
        if max_packets > 0 and packet_count >= max_packets:
            out(f"\n(Stopped after {max_packets} packets)")
            break

    out("\n====================================")
    out("Summary:")
    out(f"  Total packets read:  {packet_count}")
    out(f"  Parse errors:        {parse_errors}")
    out("====================================")
    reader.close()
    return 0


if __name__ == "__main__":
    init_process()
    sys.exit(main(sys.argv))
