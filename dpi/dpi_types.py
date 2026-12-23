"""Shared data types (port of types.h / types.cpp)."""

import string
import threading
from dataclasses import dataclass
from enum import Enum, IntEnum
from typing import NamedTuple


# ============================================================================
# Five-Tuple: Uniquely identifies a connection/flow
# ============================================================================
class FiveTuple(NamedTuple):
    src_ip: int
    dst_ip: int
    src_port: int
    dst_port: int
    protocol: int  # TCP=6, UDP=17

    def reverse(self):
        """Reverse tuple (for matching bidirectional flows)."""
        return FiveTuple(self.dst_ip, self.src_ip, self.dst_port,
                         self.src_port, self.protocol)

    def __str__(self):
        proto = "TCP" if self.protocol == 6 else "UDP" if self.protocol == 17 else "?"
        return (f"{ip_to_string(self.src_ip)}:{self.src_port} -> "
                f"{ip_to_string(self.dst_ip)}:{self.dst_port} ({proto})")


_MASK64 = 0xFFFFFFFFFFFFFFFF


def five_tuple_hash(flow):
    """Same value as the C++ FiveTupleHash, so flows go to the same threads."""
    h = 0
    for value in flow:
        h ^= (value + 0x9e3779b9 + (h << 6) + (h >> 2)) & _MASK64
    return h


# ============================================================================
# IP address helpers
# ============================================================================
def parse_ip(text):
    """Dotted string -> 32-bit value with the first octet in the lowest byte."""
    result = octet = shift = 0
    for char in text:
        if char == ".":
            result |= (octet << (shift & 31)) & 0xFFFFFFFF
            shift += 8
            octet = 0
        elif "0" <= char <= "9":
            octet = (octet * 10 + ord(char) - ord("0")) & 0xFFFFFFFF
    return result | ((octet << (shift & 31)) & 0xFFFFFFFF)


def ip_to_string(ip):
    return f"{ip & 0xFF}.{(ip >> 8) & 0xFF}.{(ip >> 16) & 0xFF}.{(ip >> 24) & 0xFF}"


# ============================================================================
# Application Classification
# ============================================================================
class AppType(IntEnum):
    UNKNOWN = 0
    HTTP = 1
    HTTPS = 2
    DNS = 3
    TLS = 4
    QUIC = 5
    # Specific applications (detected via SNI)
    GOOGLE = 6
    FACEBOOK = 7
    YOUTUBE = 8
    TWITTER = 9
    INSTAGRAM = 10
    NETFLIX = 11
    AMAZON = 12
    MICROSOFT = 13
    APPLE = 14
    WHATSAPP = 15
    TELEGRAM = 16
    TIKTOK = 17
    SPOTIFY = 18
    ZOOM = 19
    DISCORD = 20
    GITHUB = 21
    CLOUDFLARE = 22


_APP_NAMES = {
    AppType.UNKNOWN: "Unknown",
    AppType.HTTP: "HTTP",
    AppType.HTTPS: "HTTPS",
    AppType.DNS: "DNS",
    AppType.TLS: "TLS",
    AppType.QUIC: "QUIC",
    AppType.GOOGLE: "Google",
    AppType.FACEBOOK: "Facebook",
    AppType.YOUTUBE: "YouTube",
    AppType.TWITTER: "Twitter/X",
    AppType.INSTAGRAM: "Instagram",
    AppType.NETFLIX: "Netflix",
    AppType.AMAZON: "Amazon",
    AppType.MICROSOFT: "Microsoft",
    AppType.APPLE: "Apple",
    AppType.WHATSAPP: "WhatsApp",
    AppType.TELEGRAM: "Telegram",
    AppType.TIKTOK: "TikTok",
    AppType.SPOTIFY: "Spotify",
    AppType.ZOOM: "Zoom",
    AppType.DISCORD: "Discord",
    AppType.GITHUB: "GitHub",
    AppType.CLOUDFLARE: "Cloudflare",
}


def app_type_to_string(app):
    return _APP_NAMES.get(app, "Unknown")


def app_type_from_string(name):
    """Exact, case-sensitive lookup. Returns None for an unknown name."""
    for app in AppType:
        if app_type_to_string(app) == name:
            return app
    return None


_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)


def ascii_lower(text):
    """std::tolower in the "C" locale: only A-Z change."""
    return text.translate(_ASCII_LOWER)


# Checked top to bottom; the first match wins, so the ORDER MATTERS.
_SNI_PATTERNS = (
    # Google (including YouTube, which is owned by Google)
    (AppType.GOOGLE, ("google", "gstatic", "googleapis", "ggpht", "gvt1")),
    (AppType.YOUTUBE, ("youtube", "ytimg", "youtu.be", "yt3.ggpht")),
    (AppType.FACEBOOK, ("facebook", "fbcdn", "fb.com", "fbsbx", "meta.com")),
    (AppType.INSTAGRAM, ("instagram", "cdninstagram")),
    (AppType.WHATSAPP, ("whatsapp", "wa.me")),
    (AppType.TWITTER, ("twitter", "twimg", "x.com", "t.co")),
    (AppType.NETFLIX, ("netflix", "nflxvideo", "nflximg")),
    (AppType.AMAZON, ("amazon", "amazonaws", "cloudfront", "aws")),
    (AppType.MICROSOFT, ("microsoft", "msn.com", "office", "azure",
                         "live.com", "outlook", "bing")),
    (AppType.APPLE, ("apple", "icloud", "mzstatic", "itunes")),
    (AppType.TELEGRAM, ("telegram", "t.me")),
    (AppType.TIKTOK, ("tiktok", "tiktokcdn", "musical.ly", "bytedance")),
    (AppType.SPOTIFY, ("spotify", "scdn.co")),
    (AppType.ZOOM, ("zoom",)),
    (AppType.DISCORD, ("discord", "discordapp")),
    (AppType.GITHUB, ("github", "githubusercontent")),
    (AppType.CLOUDFLARE, ("cloudflare", "cf-")),
)


def sni_to_app_type(sni):
    """Map an SNI/domain name to an application type."""
    if not sni:
        return AppType.UNKNOWN
    lower = ascii_lower(sni)
    for app, patterns in _SNI_PATTERNS:
       if any((lower == p or lower.endswith("." + p)) if "." in p else p in lower for p in patterns):
            return app
    # SNI is present but not recognized: still TLS/HTTPS
    return AppType.HTTPS


# ============================================================================
# Connection tracking types
# ============================================================================
class ConnectionState(Enum):
    NEW = 0
    ESTABLISHED = 1
    CLASSIFIED = 2
    BLOCKED = 3
    CLOSED = 4


class PacketAction(Enum):
    FORWARD = 0   # Send to internet
    DROP = 1      # Block/drop the packet
    INSPECT = 2   # Needs further inspection
    LOG_ONLY = 3  # Forward but log


@dataclass
class Connection:
    tuple: FiveTuple
    state: ConnectionState = ConnectionState.NEW
    app_type: AppType = AppType.UNKNOWN
    sni: str = ""  # Server Name Indication (if detected)
    packets_in: int = 0
    packets_out: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    action: PacketAction = PacketAction.FORWARD
    # For TCP state tracking
    syn_seen: bool = False
    syn_ack_seen: bool = False
    fin_seen: bool = False


@dataclass
class PacketJob:
    """Packet wrapper for queue passing."""
    packet_id: int
    tuple: FiveTuple
    data: bytes
    ts_sec: int
    ts_usec: int
    eth_offset: int = 0
    ip_offset: int = 0
    transport_offset: int = 0
    payload_offset: int = 0
    payload_length: int = 0
    tcp_flags: int = 0

    @property
    def payload_data(self):
        return self.data[self.payload_offset:]


class DPIStats:
    """Engine-wide counters. Hold `lock` when updating from several threads."""

    def __init__(self):
        self.lock = threading.Lock()
        self.total_packets = 0
        self.total_bytes = 0
        self.forwarded_packets = 0
        self.dropped_packets = 0
        self.tcp_packets = 0
        self.udp_packets = 0
        self.other_packets = 0
        self.active_connections = 0
