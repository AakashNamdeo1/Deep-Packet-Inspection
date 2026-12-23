#!/usr/bin/env python3
"""Simple single-threaded test version (port of src/main_simple.cpp)."""

import sys

from dpi.compat import err, init_process, out
from dpi.packet_parser import PacketParser
from dpi.pcap_reader import PcapReader
from dpi.sni_extractor import SNIExtractor


def main(argv):
    if len(argv) < 2:
        err(f"Usage: {argv[0]} <pcap_file>")
        return 1

    reader = PcapReader()
    if not reader.open(argv[1]):
        return 1

    count = 0
    tls_count = 0
    out("Processing packets...")

    while True:
        raw = reader.read_next_packet()
        if raw is None:
            break
        count += 1
        parsed = PacketParser.parse(raw)
        if parsed is None or not parsed.has_ip:
            continue

        line = (f"Packet {count}: {parsed.src_ip}:{parsed.src_port}"
                f" -> {parsed.dest_ip}:{parsed.dest_port}")

        # Try SNI extraction for HTTPS packets
        if parsed.has_tcp and parsed.dest_port == 443 and parsed.payload_length > 0:
            data = raw.data
            offset = 14 + (data[14] & 0x0F) * 4
            offset += (data[offset + 12] >> 4) * 4
            if offset < len(data):
                sni = SNIExtractor.extract(data[offset:])
                if sni is not None:
                    line += f" [SNI: {sni}]"
                    tls_count += 1
        out(line)

    out(f"\nTotal packets: {count}")
    out(f"SNI extracted: {tls_count}")
    reader.close()
    return 0


if __name__ == "__main__":
    init_process()
    sys.exit(main(sys.argv))
