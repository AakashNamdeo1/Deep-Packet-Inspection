"""Per-thread flow table (port of connection_tracker.h / .cpp)."""

import threading
import time
from collections import Counter, OrderedDict
from typing import NamedTuple

from .dpi_types import (Connection, ConnectionState, PacketAction,
                        app_type_to_string)


class TrackerStats(NamedTuple):
    active_connections: int
    total_connections_seen: int
    classified_connections: int
    blocked_connections: int


class ConnectionTracker:
    """Each fast-path thread owns one, so no locking is needed."""

    def __init__(self, fp_id, max_connections=100000):
        self.fp_id = fp_id
        self.max_connections = max_connections
        # Kept in last-seen order, so the oldest entry is always first.
        self._connections = OrderedDict()
        self._total_seen = 0
        self._classified_count = 0
        self._blocked_count = 0

    def get_or_create_connection(self, flow):
        conn = self._connections.get(flow)
        if conn is not None:
            return conn
        if len(self._connections) >= self.max_connections:
            self._evict_oldest()
        now = time.monotonic()
        conn = Connection(tuple=flow, first_seen=now, last_seen=now)
        self._connections[flow] = conn
        self._total_seen += 1
        return conn

    def get_connection(self, flow):
        """Look up a flow in either direction; None if unknown."""
        return self._connections.get(flow) or self._connections.get(flow.reverse())

    def update_connection(self, conn, packet_size, is_outbound):
        conn.last_seen = time.monotonic()
        self._connections.move_to_end(conn.tuple)
        if is_outbound:
            conn.packets_out += 1
            conn.bytes_out += packet_size
        else:
            conn.packets_in += 1
            conn.bytes_in += packet_size

    def classify_connection(self, conn, app, sni):
        if conn.state != ConnectionState.CLASSIFIED:
            conn.app_type = app
            conn.sni = sni
            conn.state = ConnectionState.CLASSIFIED
            self._classified_count += 1

    def block_connection(self, conn):
        conn.state = ConnectionState.BLOCKED
        conn.action = PacketAction.DROP
        self._blocked_count += 1

    def close_connection(self, flow):
        conn = self._connections.get(flow)
        if conn is not None:
            conn.state = ConnectionState.CLOSED

    def cleanup_stale(self, timeout=300):
        """Remove closed and timed-out flows; returns how many were removed."""
        now = time.monotonic()
        stale = [flow for flow, conn in self._connections.items()
                 if int(now - conn.last_seen) > timeout
                 or conn.state == ConnectionState.CLOSED]
        for flow in stale:
            del self._connections[flow]
        return len(stale)

    def get_all_connections(self):
        return list(self._connections.values())

    def get_active_count(self):
        return len(self._connections)

    def get_stats(self):
        return TrackerStats(len(self._connections), self._total_seen,
                            self._classified_count, self._blocked_count)

    def clear(self):
        self._connections.clear()

    def for_each(self, callback):
        for conn in self._connections.values():
            callback(conn)

    def _evict_oldest(self):
        if self._connections:
            self._connections.popitem(last=False)


class GlobalStats(NamedTuple):
    total_active_connections: int
    total_connections_seen: int
    app_distribution: Counter
    top_domains: list  # [(domain, count)], at most 20


class GlobalConnectionTable:
    """Aggregates statistics from all fast-path trackers."""

    def __init__(self, num_fps):
        self._trackers = [None] * num_fps
        self._lock = threading.Lock()

    def register_tracker(self, fp_id, tracker):
        with self._lock:
            if fp_id < len(self._trackers):
                self._trackers[fp_id] = tracker

    def get_global_stats(self):
        with self._lock:
            active = seen = 0
            apps = Counter()
            domains = Counter()
            for tracker in self._trackers:
                if tracker is None:
                    continue
                stats = tracker.get_stats()
                active += stats.active_connections
                seen += stats.total_connections_seen
                for conn in tracker.get_all_connections():
                    apps[conn.app_type] += 1
                    if conn.sni:
                        domains[conn.sni] += 1
            return GlobalStats(active, seen, apps, domains.most_common(20))

    def generate_report(self):
        stats = self.get_global_stats()
        lines = [
            "",
            "╔══════════════════════════════════════════════════════════════╗",
            "║               CONNECTION STATISTICS REPORT                    ║",
            "╠══════════════════════════════════════════════════════════════╣",
            f"║ Active Connections:     {stats.total_active_connections:>10}                          ║",
            f"║ Total Connections Seen: {stats.total_connections_seen:>10}                          ║",
            "╠══════════════════════════════════════════════════════════════╣",
            "║                    APPLICATION BREAKDOWN                      ║",
            "╠══════════════════════════════════════════════════════════════╣",
        ]
        total = sum(stats.app_distribution.values())
        for app, count in stats.app_distribution.most_common():
            pct = 100.0 * count / total if total > 0 else 0.0
            lines.append(f"║ {app_type_to_string(app):<20}{count:>10} ({pct:>5.1f}%)           ║")

        if stats.top_domains:
            lines += [
                "╠══════════════════════════════════════════════════════════════╣",
                "║                      TOP DOMAINS                             ║",
                "╠══════════════════════════════════════════════════════════════╣",
            ]
            for domain, count in stats.top_domains:
                # C++ truncates and pads by bytes, not characters
                raw = domain.encode("utf-8", "surrogateescape")
                if len(raw) > 35:
                    raw = raw[:32] + b"..."
                name = raw.ljust(40).decode("utf-8", "surrogateescape")
                lines.append(f"║ {name}{count:>10}           ║")

        lines.append("╚══════════════════════════════════════════════════════════════╝")
        return "\n".join(lines) + "\n"
