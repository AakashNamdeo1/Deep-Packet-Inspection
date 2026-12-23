"""PCAP file reading and writing (port of pcap_reader.h / pcap_reader.cpp)."""

import struct
from typing import NamedTuple

from .compat import err, out

PCAP_MAGIC_NATIVE = 0xa1b2c3d4   # Native byte order
PCAP_MAGIC_SWAPPED = 0xd4c3b2a1  # Swapped byte order

_GLOBAL_HEADER = struct.Struct("<IHHiIII")  # 24 bytes
_PACKET_HEADER = struct.Struct("<IIII")     # 16 bytes
_PACKET_HEADER_SWAPPED = struct.Struct(">IIII")


def _swap16(value):
    return ((value & 0xFF00) >> 8) | ((value & 0x00FF) << 8)


def _swap32(value):
    return (((value & 0xFF000000) >> 24) | ((value & 0x00FF0000) >> 8) |
            ((value & 0x0000FF00) << 8) | ((value & 0x000000FF) << 24))


class PcapGlobalHeader(NamedTuple):
    magic_number: int
    version_major: int
    version_minor: int
    thiszone: int
    sigfigs: int
    snaplen: int
    network: int  # Data link type (1 = Ethernet)

    def pack(self):
        return _GLOBAL_HEADER.pack(*self)


class PcapPacketHeader(NamedTuple):
    ts_sec: int
    ts_usec: int
    incl_len: int  # Number of bytes saved in file
    orig_len: int  # Actual length of packet


class RawPacket(NamedTuple):
    header: PcapPacketHeader
    data: bytes


class PcapReader:
    def __init__(self):
        self._file = None
        self.global_header = None
        self.needs_byte_swap = False

    def open(self, filename):
        self.close()
        try:
            self._file = open(filename, "rb")
        except (OSError, ValueError):
            err(f"Error: Could not open file: {filename}")
            return False

        try:
            blob = self._file.read(_GLOBAL_HEADER.size)
        except OSError:
            blob = b""
        if len(blob) < _GLOBAL_HEADER.size:
            err("Error: Could not read PCAP global header")
            self.close()
            return False

        header = PcapGlobalHeader(*_GLOBAL_HEADER.unpack(blob))
        if header.magic_number == PCAP_MAGIC_NATIVE:
            self.needs_byte_swap = False
        elif header.magic_number == PCAP_MAGIC_SWAPPED:
            self.needs_byte_swap = True
            # As in the original, the magic number itself is left as read.
            header = header._replace(
                version_major=_swap16(header.version_major),
                version_minor=_swap16(header.version_minor),
                snaplen=_swap32(header.snaplen),
                network=_swap32(header.network))
        else:
            err(f"Error: Invalid PCAP magic number: 0x{header.magic_number:x}")
            self.close()
            return False
        self.global_header = header

        out(f"Opened PCAP file: {filename}")
        out(f"  Version: {header.version_major}.{header.version_minor}")
        out(f"  Snaplen: {header.snaplen} bytes")
        out(f"  Link type: {header.network}"
            f"{' (Ethernet)' if header.network == 1 else ''}")
        return True

    def close(self):
        if self._file is not None:
            self._file.close()
            self._file = None
        self.needs_byte_swap = False

    def is_open(self):
        return self._file is not None

    def read_next_packet(self):
        """Return the next RawPacket, or None when there are no more."""
        if self._file is None:
            return None
        blob = self._file.read(_PACKET_HEADER.size)
        if len(blob) < _PACKET_HEADER.size:
            return None  # End of file
        layout = _PACKET_HEADER_SWAPPED if self.needs_byte_swap else _PACKET_HEADER
        header = PcapPacketHeader(*layout.unpack(blob))

        if header.incl_len > self.global_header.snaplen or header.incl_len > 65535:
            err(f"Error: Invalid packet length: {header.incl_len}")
            return None

        data = self._file.read(header.incl_len)
        if len(data) < header.incl_len:
            err("Error: Could not read packet data")
            return None
        return RawPacket(header, data)


class PcapWriter:
    """Output capture. Like std::ofstream, a failed write is silently ignored."""

    def __init__(self, filename):
        self._file = open(filename, "wb")  # raises OSError/ValueError
        self._failed = False

    def _write(self, blob):
        if self._failed or self._file is None:
            return
        try:
            self._file.write(blob)
        except OSError:
            self._failed = True

    def write_header(self, header):
        self._write(header.pack())

    def write_packet(self, ts_sec, ts_usec, data):
        # Captured and original length are both set to the captured length.
        self._write(_PACKET_HEADER.pack(ts_sec, ts_usec, len(data), len(data)))
        self._write(data)

    def close(self):
        if self._file is None:
            return
        try:
            self._file.close()
        except OSError:
            pass
        self._file = None
