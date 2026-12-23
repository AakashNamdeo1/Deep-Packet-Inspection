"""Ethernet / IPv4 / TCP / UDP parsing (port of packet_parser.h / .cpp)."""

import struct
from dataclasses import dataclass


class TCPFlags:
    FIN = 0x01
    SYN = 0x02
    RST = 0x04
    PSH = 0x08
    ACK = 0x10
    URG = 0x20


class Protocol:
    ICMP = 1
    TCP = 6
    UDP = 17


class EtherType:
    IPv4 = 0x0800
    IPv6 = 0x86DD
    ARP = 0x0806


@dataclass
class ParsedPacket:
    """Human-readable view of one packet. Absent layers stay zero/empty."""
    timestamp_sec: int = 0
    timestamp_usec: int = 0
    # Ethernet layer
    src_mac: str = ""
    dest_mac: str = ""
    ether_type: int = 0
    # IP layer
    has_ip: bool = False
    ip_version: int = 0
    src_ip: str = ""
    dest_ip: str = ""
    protocol: int = 0
    ttl: int = 0
    # Transport layer
    has_tcp: bool = False
    has_udp: bool = False
    src_port: int = 0
    dest_port: int = 0
    # TCP-specific
    tcp_flags: int = 0
    seq_number: int = 0
    ack_number: int = 0
    # Payload
    payload_length: int = 0
    payload_data: bytes = b""


class PacketParser:
    @staticmethod
    def parse(raw):
        """Return a ParsedPacket, or None if the packet is malformed."""
        data = raw.data
        length = len(data)
        parsed = ParsedPacket(timestamp_sec=raw.header.ts_sec,
                              timestamp_usec=raw.header.ts_usec)

        # Ethernet header: 14 bytes
        if length < 14:
            return None
        parsed.dest_mac = PacketParser.mac_to_string(data[0:6])
        parsed.src_mac = PacketParser.mac_to_string(data[6:12])
        parsed.ether_type = (data[12] << 8) | data[13]
        offset = 14

        if parsed.ether_type == EtherType.IPv4:
            # IPv4 header: at least 20 bytes
            if length < offset + 20:
                return None
            version_ihl = data[offset]
            parsed.ip_version = version_ihl >> 4
            if parsed.ip_version != 4:
                return None
            header_len = (version_ihl & 0x0F) * 4
            if header_len < 20 or length < offset + header_len:
                return None
            parsed.ttl = data[offset + 8]
            parsed.protocol = data[offset + 9]
            parsed.src_ip = "%d.%d.%d.%d" % tuple(data[offset + 12:offset + 16])
            parsed.dest_ip = "%d.%d.%d.%d" % tuple(data[offset + 16:offset + 20])
            parsed.has_ip = True
            offset += header_len

            if parsed.protocol == Protocol.TCP:
                if length < offset + 20:
                    return None
                (parsed.src_port, parsed.dest_port, parsed.seq_number,
                 parsed.ack_number) = struct.unpack_from(">HHII", data, offset)
                tcp_len = (data[offset + 12] >> 4) * 4
                parsed.tcp_flags = data[offset + 13]
                if tcp_len < 20 or length < offset + tcp_len:
                    return None
                parsed.has_tcp = True
                offset += tcp_len
            elif parsed.protocol == Protocol.UDP:
                if length < offset + 8:
                    return None
                parsed.src_port, parsed.dest_port = struct.unpack_from(">HH", data, offset)
                parsed.has_udp = True
                offset += 8

        if offset < length:
            parsed.payload_length = length - offset
            parsed.payload_data = data[offset:]
        return parsed

    @staticmethod
    def mac_to_string(mac):
        return ":".join(f"{byte:02x}" for byte in mac)

    @staticmethod
    def protocol_to_string(protocol):
        names = {Protocol.ICMP: "ICMP", Protocol.TCP: "TCP", Protocol.UDP: "UDP"}
        return names.get(protocol, f"Unknown({protocol})")

    @staticmethod
    def tcp_flags_to_string(flags):
        order = (("SYN", TCPFlags.SYN), ("ACK", TCPFlags.ACK), ("FIN", TCPFlags.FIN),
                 ("RST", TCPFlags.RST), ("PSH", TCPFlags.PSH), ("URG", TCPFlags.URG))
        return " ".join(name for name, bit in order if flags & bit) or "none"
