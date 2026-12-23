"""Fast-path threads: tracking, inspection, blocking (port of fast_path.h / .cpp)."""

import threading
from collections import Counter
from typing import NamedTuple

from .compat import out
from .connection_tracker import ConnectionTracker
from .dpi_types import (AppType, ConnectionState, PacketAction,
                        app_type_to_string, sni_to_app_type)
from .rule_manager import BlockType
from .sni_extractor import DNSExtractor, HTTPHostExtractor, SNIExtractor
from .thread_safe_queue import ThreadSafeQueue

_REASON_LABELS = {BlockType.IP: "IP", BlockType.APP: "App",
                  BlockType.DOMAIN: "Domain", BlockType.PORT: "Port"}


class FPStats(NamedTuple):
    packets_processed: int
    packets_forwarded: int
    packets_dropped: int
    connections_tracked: int
    sni_extractions: int
    classification_hits: int


class AggregatedStats(NamedTuple):
    total_processed: int
    total_forwarded: int
    total_dropped: int
    total_connections: int


class FastPathProcessor:
    def __init__(self, fp_id, rule_manager, output_callback):
        self.fp_id = fp_id
        self.input_queue = ThreadSafeQueue(10000)
        self.conn_tracker = ConnectionTracker(fp_id)
        self._rule_manager = rule_manager
        self._output_callback = output_callback
        self._processed = 0
        self._forwarded = 0
        self._dropped = 0
        self._sni_extractions = 0
        self._classification_hits = 0
        self._running = False
        self._thread = None

    def start(self):
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        out(f"[FP{self.fp_id}] Started")

    def stop(self):
        if not self._running:
            return
        self._running = False
        self.input_queue.shutdown()
        self._thread.join()
        out(f"[FP{self.fp_id}] Stopped (processed {self._processed} packets)")

    def is_running(self):
        return self._running

    def _run(self):
        while self._running or not self.input_queue.empty():
            job = self.input_queue.pop(0.1)
            if job is None:
                continue
            self._processed += 1
            action = self._process_packet(job)
            if self._output_callback:
                self._output_callback(job, action)
            if action == PacketAction.DROP:
                self._dropped += 1
            else:
                self._forwarded += 1
        # C++ prunes closed/stale flows whenever it sits idle, which for a
        # capture file happens after the last packet. Doing it here gives the
        # same report no matter how fast Python happens to run.
        self.conn_tracker.cleanup_stale(300)

    def _process_packet(self, job):
        conn = self.conn_tracker.get_or_create_connection(job.tuple)
        # All packets from the user are treated as outbound
        self.conn_tracker.update_connection(conn, len(job.data), True)
        if job.tuple.protocol == 6:  # TCP
            self._update_tcp_state(conn, job.tcp_flags)
        if conn.state == ConnectionState.BLOCKED:
            return PacketAction.DROP
        if conn.state != ConnectionState.CLASSIFIED and job.payload_length > 0:
            self._inspect_payload(job, conn)
        # Checked even for classified flows, as rules might change
        return self._check_rules(job, conn)

    def _inspect_payload(self, job, conn):
        if job.payload_length == 0 or job.payload_offset >= len(job.data):
            return
        if self._try_extract_sni(job, conn):
            return
        if self._try_extract_http_host(job, conn):
            return
        if job.tuple.dst_port == 53 or job.tuple.src_port == 53:
            domain = DNSExtractor.extract_query(job.payload_data)
            if domain is not None:
                self.conn_tracker.classify_connection(conn, AppType.DNS, domain)
                return
        # Port-based fallback
        if job.tuple.dst_port == 80:
            self.conn_tracker.classify_connection(conn, AppType.HTTP, "")
        elif job.tuple.dst_port == 443:
            self.conn_tracker.classify_connection(conn, AppType.HTTPS, "")

    def _try_extract_sni(self, job, conn):
        # Port 443, or anything big enough to look like TLS
        if job.tuple.dst_port != 443 and job.payload_length < 50:
            return False
        sni = SNIExtractor.extract(job.payload_data)
        if sni is None:
            return False
        self._sni_extractions += 1
        app = sni_to_app_type(sni)
        self.conn_tracker.classify_connection(conn, app, sni)
        if app not in (AppType.UNKNOWN, AppType.HTTPS):
            self._classification_hits += 1
        return True

    def _try_extract_http_host(self, job, conn):
        if job.tuple.dst_port != 80:
            return False
        host = HTTPHostExtractor.extract(job.payload_data)
        if host is None:
            return False
        app = sni_to_app_type(host)
        self.conn_tracker.classify_connection(conn, app, host)
        if app not in (AppType.UNKNOWN, AppType.HTTP):
            self._classification_hits += 1
        return True

    def _check_rules(self, job, conn):
        if self._rule_manager is None:
            return PacketAction.FORWARD
        reason = self._rule_manager.should_block(
            job.tuple.src_ip, job.tuple.dst_port, conn.app_type, conn.sni)
        if reason is None:
            return PacketAction.FORWARD
        out(f"[FP{self.fp_id}] BLOCKED packet: "
            f"{_REASON_LABELS[reason.type]} {reason.detail}")
        self.conn_tracker.block_connection(conn)
        return PacketAction.DROP

    @staticmethod
    def _update_tcp_state(conn, flags):
        fin, syn, rst, ack = 0x01, 0x02, 0x04, 0x10
        if flags & syn:
            if flags & ack:
                conn.syn_ack_seen = True
            else:
                conn.syn_seen = True
        if (conn.syn_seen and conn.syn_ack_seen and flags & ack
                and conn.state == ConnectionState.NEW):
            conn.state = ConnectionState.ESTABLISHED
        if flags & fin:
            conn.fin_seen = True
        if flags & rst:
            conn.state = ConnectionState.CLOSED
        if conn.fin_seen and flags & ack:
            conn.state = ConnectionState.CLOSED

    def get_stats(self):
        return FPStats(self._processed, self._forwarded, self._dropped,
                       self.conn_tracker.get_active_count(),
                       self._sni_extractions, self._classification_hits)


class FPManager:
    def __init__(self, num_fps, rule_manager, output_callback):
        self._fps = [FastPathProcessor(i, rule_manager, output_callback)
                     for i in range(num_fps)]
        out(f"[FPManager] Created {num_fps} fast path processors")

    def start_all(self):
        for fp in self._fps:
            fp.start()

    def stop_all(self):
        for fp in self._fps:
            fp.stop()

    def get_fp(self, index):
        return self._fps[index]

    def get_queues(self):
        return [fp.input_queue for fp in self._fps]

    def get_num_fps(self):
        return len(self._fps)

    def get_aggregated_stats(self):
        stats = [fp.get_stats() for fp in self._fps]
        return AggregatedStats(sum(s.packets_processed for s in stats),
                               sum(s.packets_forwarded for s in stats),
                               sum(s.packets_dropped for s in stats),
                               sum(s.connections_tracked for s in stats))

    def generate_classification_report(self):
        apps = Counter()
        for fp in self._fps:
            for conn in fp.conn_tracker.get_all_connections():
                apps[conn.app_type] += 1
        total = sum(apps.values())
        unknown = apps[AppType.UNKNOWN]
        classified = total - unknown
        classified_pct = 100.0 * classified / total if total > 0 else 0.0
        unknown_pct = 100.0 * unknown / total if total > 0 else 0.0

        lines = [
            "",
            "╔══════════════════════════════════════════════════════════════╗",
            "║                 APPLICATION CLASSIFICATION REPORT             ║",
            "╠══════════════════════════════════════════════════════════════╣",
            f"║ Total Connections:    {total:>10}                           ║",
            f"║ Classified:           {classified:>10} ({classified_pct:.1f}%)                  ║",
            f"║ Unidentified:         {unknown:>10} ({unknown_pct:.1f}%)                  ║",
            "╠══════════════════════════════════════════════════════════════╣",
            "║                    APPLICATION DISTRIBUTION                   ║",
            "╠══════════════════════════════════════════════════════════════╣",
        ]
        for app, count in apps.most_common():
            pct = 100.0 * count / total if total > 0 else 0.0
            bar = "#" * int(pct / 5)
            lines.append(f"║ {app_type_to_string(app):<15}{count:>8} "
                         f"{pct:>5.1f}% {bar:<20}   ║")
        lines.append("╚══════════════════════════════════════════════════════════════╝")
        return "\n".join(lines) + "\n"
