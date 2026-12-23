"""Blocking rules of the modular engine (port of rule_manager.h / .cpp)."""

import os
import threading
from enum import Enum
from typing import NamedTuple

from .compat import out, stoi
from .dpi_types import (app_type_from_string, app_type_to_string, ascii_lower,
                        ip_to_string, parse_ip)


class BlockType(Enum):
    IP = 0
    APP = 1
    DOMAIN = 2
    PORT = 3


class BlockReason(NamedTuple):
    type: BlockType
    detail: str


class RuleStats(NamedTuple):
    blocked_ips: int
    blocked_apps: int
    blocked_domains: int
    blocked_ports: int


class RuleManager:
    """Thread-safe rules: source IP, application, domain and destination port."""

    def __init__(self):
        self._lock = threading.Lock()
        # dicts are used as insertion-ordered sets
        self._ips = {}
        self._apps = {}
        self._domains = {}
        self._patterns = []  # wildcard domains
        self._ports = {}

    # ---------- IP ----------
    def block_ip(self, ip):
        ip = parse_ip(ip) if isinstance(ip, str) else ip
        with self._lock:
            self._ips[ip] = None
            out(f"[RuleManager] Blocked IP: {ip_to_string(ip)}")

    def unblock_ip(self, ip):
        ip = parse_ip(ip) if isinstance(ip, str) else ip
        with self._lock:
            self._ips.pop(ip, None)
            out(f"[RuleManager] Unblocked IP: {ip_to_string(ip)}")

    def is_ip_blocked(self, ip):
        with self._lock:
            return ip in self._ips

    def get_blocked_ips(self):
        with self._lock:
            return [ip_to_string(ip) for ip in self._ips]

    # ---------- Application ----------
    def block_app(self, app):
        with self._lock:
            self._apps[app] = None
            out(f"[RuleManager] Blocked app: {app_type_to_string(app)}")

    def unblock_app(self, app):
        with self._lock:
            self._apps.pop(app, None)
            out(f"[RuleManager] Unblocked app: {app_type_to_string(app)}")

    def is_app_blocked(self, app):
        with self._lock:
            return app in self._apps

    def get_blocked_apps(self):
        with self._lock:
            return list(self._apps)

    # ---------- Domain ----------
    def block_domain(self, domain):
        """Exact name, or a wildcard such as *.facebook.com."""
        with self._lock:
            if "*" in domain:
                self._patterns.append(domain)
            else:
                self._domains[domain] = None
            out(f"[RuleManager] Blocked domain: {domain}")

    def unblock_domain(self, domain):
        with self._lock:
            if "*" in domain:
                if domain in self._patterns:
                    self._patterns.remove(domain)
            else:
                self._domains.pop(domain, None)
            out(f"[RuleManager] Unblocked domain: {domain}")

    @staticmethod
    def domain_matches_pattern(domain, pattern):
        if pattern.startswith("*."):
            # *.example.com matches subdomains and the bare domain
            return domain.endswith(pattern[1:]) or domain == pattern[2:]
        return False

    def is_domain_blocked(self, domain):
        with self._lock:
            if domain in self._domains:  # exact, case-sensitive
                return True
            lower = ascii_lower(domain)
            return any(self.domain_matches_pattern(lower, ascii_lower(pattern))
                       for pattern in self._patterns)

    def get_blocked_domains(self):
        with self._lock:
            return list(self._domains) + list(self._patterns)

    # ---------- Port ----------
    def block_port(self, port):
        with self._lock:
            self._ports[port] = None
            out(f"[RuleManager] Blocked port: {port}")

    def unblock_port(self, port):
        with self._lock:
            self._ports.pop(port, None)

    def is_port_blocked(self, port):
        with self._lock:
            return port in self._ports

    # ---------- Combined check ----------
    def should_block(self, src_ip, dst_port, app, domain):
        """BlockReason if the packet must be dropped, otherwise None."""
        if self.is_ip_blocked(src_ip):
            return BlockReason(BlockType.IP, ip_to_string(src_ip))
        if self.is_port_blocked(dst_port):
            return BlockReason(BlockType.PORT, str(dst_port))
        if self.is_app_blocked(app):
            return BlockReason(BlockType.APP, app_type_to_string(app))
        if domain and self.is_domain_blocked(domain):
            return BlockReason(BlockType.DOMAIN, domain)
        return None

    # ---------- Persistence ----------
    def save_rules(self, filename):
        try:
            file = open(filename, "w", encoding="utf-8", errors="surrogateescape")
        except (OSError, ValueError):
            return False
        with file:
            file.write("[BLOCKED_IPS]\n")
            for ip in self.get_blocked_ips():
                file.write(f"{ip}\n")
            file.write("\n[BLOCKED_APPS]\n")
            for app in self.get_blocked_apps():
                file.write(f"{app_type_to_string(app)}\n")
            file.write("\n[BLOCKED_DOMAINS]\n")
            for domain in self.get_blocked_domains():
                file.write(f"{domain}\n")
            file.write("\n[BLOCKED_PORTS]\n")
            with self._lock:
                for port in self._ports:
                    file.write(f"{port}\n")
        out(f"[RuleManager] Rules saved to: {filename}")
        return True

    def load_rules(self, filename):
        try:
            with open(filename, "rb") as file:
                lines = file.read().split(b"\n")
        except (OSError, ValueError):
            return False

        section = ""
        for raw_line in lines:
            # Windows text mode turns CRLF into LF; elsewhere the CR is kept.
            if os.name == "nt" and raw_line.endswith(b"\r"):
                raw_line = raw_line[:-1]
            line = raw_line.decode("utf-8", "surrogateescape")
            if not line:
                continue
            if line.startswith("["):
                section = line
            elif section == "[BLOCKED_IPS]":
                self.block_ip(line)
            elif section == "[BLOCKED_APPS]":
                app = app_type_from_string(line)
                if app is not None:
                    self.block_app(app)
            elif section == "[BLOCKED_DOMAINS]":
                self.block_domain(line)
            elif section == "[BLOCKED_PORTS]":
                self.block_port(stoi(line) & 0xFFFF)
        out(f"[RuleManager] Rules loaded from: {filename}")
        return True

    def clear_all(self):
        with self._lock:
            self._ips.clear()
            self._apps.clear()
            self._domains.clear()
            self._patterns.clear()
            self._ports.clear()
        out("[RuleManager] All rules cleared")

    def get_stats(self):
        with self._lock:
            return RuleStats(len(self._ips), len(self._apps),
                             len(self._domains) + len(self._patterns), len(self._ports))
