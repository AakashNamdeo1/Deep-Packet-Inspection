"""Payload inspection (port of sni_extractor.h / sni_extractor.cpp).

Every function takes the transport payload as bytes and returns None when
nothing is found. An empty string is a real (found, but empty) result.

TLS Client Hello layout:
  record:    type(1)=0x16, version(2), length(2)
  handshake: type(1)=0x01, length(3), client version(2), random(32),
             session id (1 + n), cipher suites (2 + n), compression (1 + n),
             extensions (2 + n)
  SNI ext (type 0x0000): type(2), length(2), list length(2),
             name type(1)=0x00, name length(2), name
"""

import re


def _decode(data):
    # surrogateescape keeps every byte, like std::string does
    return data.decode("utf-8", "surrogateescape")


def _u16(data, offset):
    return (data[offset] << 8) | data[offset + 1]


class SNIExtractor:
    CONTENT_TYPE_HANDSHAKE = 0x16
    HANDSHAKE_CLIENT_HELLO = 0x01
    EXTENSION_SNI = 0x0000
    SNI_TYPE_HOSTNAME = 0x00

    @classmethod
    def is_tls_client_hello(cls, payload):
        length = len(payload)
        if length < 9:
            return False
        if payload[0] != cls.CONTENT_TYPE_HANDSHAKE:
            return False
        if not 0x0300 <= _u16(payload, 1) <= 0x0304:
            return False
        if _u16(payload, 3) > length - 5:
            return False
        return payload[5] == cls.HANDSHAKE_CLIENT_HELLO

    @classmethod
    def extract(cls, payload):
        if not cls.is_tls_client_hello(payload):
            return None
        length = len(payload)
        offset = 5 + 4 + 2 + 32  # record hdr, handshake hdr, version, random

        # Session ID
        if offset >= length:
            return None
        offset += 1 + payload[offset]
        # Cipher suites
        if offset + 2 > length:
            return None
        offset += 2 + _u16(payload, offset)
        # Compression methods
        if offset >= length:
            return None
        offset += 1 + payload[offset]
        # Extensions
        if offset + 2 > length:
            return None
        extensions_length = _u16(payload, offset)
        offset += 2
        end = min(offset + extensions_length, length)  # truncated: try anyway

        while offset + 4 <= end:
            ext_type = _u16(payload, offset)
            ext_length = _u16(payload, offset + 2)
            offset += 4
            if offset + ext_length > end:
                break
            if ext_type == cls.EXTENSION_SNI:
                if ext_length < 5:
                    break
                if _u16(payload, offset) < 3:  # SNI list length
                    break
                name_type = payload[offset + 2]
                name_length = _u16(payload, offset + 3)
                if name_type != cls.SNI_TYPE_HOSTNAME:
                    break
                if name_length > ext_length - 5:
                    break
                return _decode(payload[offset + 5:offset + 5 + name_length])
            offset += ext_length
        return None

    @staticmethod
    def extract_extensions(payload):
        """A stub in the original as well: always returns an empty list."""
        return []


class HTTPHostExtractor:
    """Host header of an unencrypted HTTP request."""

    METHODS = (b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"PATC", b"OPTI")
    _HOST = re.compile(rb"host:[ \t]*([^\r\n]*)", re.IGNORECASE)

    @classmethod
    def is_http_request(cls, payload):
        return len(payload) >= 4 and payload[:4] in cls.METHODS

    @classmethod
    def extract(cls, payload):
        if not cls.is_http_request(payload):
            return None
        for match in cls._HOST.finditer(payload):
            # The C++ scan stops 6 bytes before the end of the payload.
            if match.start() + 6 >= len(payload):
                break
            if match.group(1):
                return _decode(match.group(1).split(b":", 1)[0])  # drop the port
        return None


class DNSExtractor:
    """Queried domain of a DNS request."""

    @staticmethod
    def is_dns_query(payload):
        if len(payload) < 12:
            return False
        if payload[2] & 0x80:  # QR bit set: a response
            return False
        return _u16(payload, 4) != 0  # QDCOUNT

    @classmethod
    def extract_query(cls, payload):
        if not cls.is_dns_query(payload):
            return None
        length = len(payload)
        offset = 12
        labels = []
        while offset < length:
            label_length = payload[offset]
            if label_length == 0 or label_length > 63:  # end, or compression
                break
            offset += 1
            if offset + label_length > length:
                break
            labels.append(payload[offset:offset + label_length])
            offset += label_length
        return _decode(b".".join(labels)) if labels else None


class QUICSNIExtractor:
    """Simplified QUIC support. Not used by any of the programs."""

    @staticmethod
    def is_quic_initial(payload):
        return len(payload) >= 5 and bool(payload[0] & 0x80)  # long header

    @classmethod
    def extract(cls, payload):
        if not cls.is_quic_initial(payload):
            return None
        # Look for a Client Hello inside the packet. (The C++ code also tries
        # positions 0-4, which reads memory before the buffer; skipped here.)
        for i in range(5, len(payload) - 50):
            if payload[i] == 0x01:
                result = SNIExtractor.extract(payload[i - 5:])
                if result is not None:
                    return result
        return None
