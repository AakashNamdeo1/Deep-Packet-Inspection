"""Orchestrator of the modular engine (port of dpi_engine.h / .cpp).

  Reader -> Load Balancers -> Fast Paths -> Output Queue -> Output Writer
"""

import sys
import threading
import time
from dataclasses import dataclass

from .compat import die, err, out
from .connection_tracker import GlobalConnectionTable
from .dpi_types import (DPIStats, FiveTuple, PacketAction, PacketJob,
                        app_type_from_string, parse_ip)
from .fast_path import FPManager
from .load_balancer import LBManager
from .packet_parser import PacketParser
from .pcap_reader import PcapReader, PcapWriter
from .rule_manager import RuleManager
from .thread_safe_queue import ThreadSafeQueue


@dataclass
class Config:
    num_load_balancers: int = 2
    fps_per_lb: int = 2
    queue_size: int = 10000
    rules_file: str = ""
    verbose: bool = False


class DPIEngine:
    def __init__(self, config):
        self.config = config
        self.rule_manager = None
        self.fp_manager = None
        self.lb_manager = None
        self.global_conn_table = None
        self.output_queue = ThreadSafeQueue(10000)
        self.stats = DPIStats()
        self._output = None
        self._output_lock = threading.Lock()
        self._output_thread = None
        self._reader_thread = None
        self._running = False
        self._processing_complete = False

        lbs, fps = config.num_load_balancers, config.fps_per_lb
        out()
        out("╔══════════════════════════════════════════════════════════════╗")
        out("║                    DPI ENGINE v1.0                            ║")
        out("║               Deep Packet Inspection System                   ║")
        out("╠══════════════════════════════════════════════════════════════╣")
        out("║ Configuration:                                                ║")
        out(f"║   Load Balancers:    {lbs:>3}                                       ║")
        out(f"║   FPs per LB:        {fps:>3}                                       ║")
        out(f"║   Total FP threads:  {lbs * fps:>3}                                       ║")
        out("╚══════════════════════════════════════════════════════════════╝")

    def initialize(self):
        self.rule_manager = RuleManager()
        if self.config.rules_file:
            self.rule_manager.load_rules(self.config.rules_file)

        total_fps = self.config.num_load_balancers * self.config.fps_per_lb
        self.fp_manager = FPManager(total_fps, self.rule_manager, self._handle_output)
        self.lb_manager = LBManager(self.config.num_load_balancers,
                                    self.config.fps_per_lb,
                                    self.fp_manager.get_queues())
        if total_fps < 0:  # the C++ program aborts on a negative thread count
            die("terminate called after throwing an instance of 'std::length_error'", 134)
        self.global_conn_table = GlobalConnectionTable(total_fps)
        for i in range(total_fps):
            self.global_conn_table.register_tracker(i, self.fp_manager.get_fp(i).conn_tracker)

        out("[DPIEngine] Initialized successfully")
        return True

    def start(self):
        if self._running:
            return
        self._running = True
        self._processing_complete = False
        self._output_thread = threading.Thread(target=self._output_loop, daemon=True)
        self._output_thread.start()
        self.fp_manager.start_all()
        self.lb_manager.start_all()
        out("[DPIEngine] All threads started")

    def stop(self):
        if not self._running:
            return
        self._running = False
        if self.lb_manager:
            self.lb_manager.stop_all()  # first, because they feed the FPs
        if self.fp_manager:
            self.fp_manager.stop_all()
        self.output_queue.shutdown()
        if self._output_thread:
            self._output_thread.join()
        out("[DPIEngine] All threads stopped")

    def wait_for_completion(self):
        if self._reader_thread:
            self._reader_thread.join()
        time.sleep(0.5)  # let the queues drain
        self._processing_complete = True

    def process_file(self, input_file, output_file):
        out(f"\n[DPIEngine] Processing: {input_file}")
        out(f"[DPIEngine] Output to:  {output_file}\n")

        if self.rule_manager is None and not self.initialize():
            return False
        try:
            self._output = PcapWriter(output_file)
        except (OSError, ValueError):
            err("[DPIEngine] Error: Cannot open output file")
            return False

        self.start()
        self._reader_thread = threading.Thread(
            target=self._reader_loop, args=(input_file,), daemon=True)
        self._reader_thread.start()
        self.wait_for_completion()
        time.sleep(0.2)
        self.stop()
        self._output.close()

        sys.stdout.write(self.generate_report())
        sys.stdout.write(self.fp_manager.generate_classification_report())
        return True

    def _reader_loop(self, input_file):
        reader = PcapReader()
        if not reader.open(input_file):
            err("[Reader] Error: Cannot open input file")
            return
        with self._output_lock:
            self._output.write_header(reader.global_header)

        packet_id = 0
        out("[Reader] Starting packet processing...")
        while True:
            raw = reader.read_next_packet()
            if raw is None:
                break
            parsed = PacketParser.parse(raw)
            if parsed is None:
                continue
            if not parsed.has_ip or not (parsed.has_tcp or parsed.has_udp):
                continue  # only IP packets with TCP/UDP
            job = self._create_packet_job(raw, parsed, packet_id)
            packet_id += 1

            with self.stats.lock:
                self.stats.total_packets += 1
                self.stats.total_bytes += len(raw.data)
                if parsed.has_tcp:
                    self.stats.tcp_packets += 1
                elif parsed.has_udp:
                    self.stats.udp_packets += 1

            self.lb_manager.get_lb_for_packet(job.tuple).input_queue.push(job)

        out(f"[Reader] Finished reading {packet_id} packets")
        reader.close()

    @staticmethod
    def _create_packet_job(raw, parsed, packet_id):
        flow = FiveTuple(parse_ip(parsed.src_ip), parse_ip(parsed.dest_ip),
                         parsed.src_port, parsed.dest_port, parsed.protocol)
        data = raw.data
        job = PacketJob(packet_id=packet_id, tuple=flow, data=data,
                        ts_sec=raw.header.ts_sec, ts_usec=raw.header.ts_usec,
                        tcp_flags=parsed.tcp_flags, ip_offset=14)
        if len(data) > 14:
            job.transport_offset = 14 + (data[14] & 0x0F) * 4
            if parsed.has_tcp and len(data) > job.transport_offset:
                tcp_len = (data[job.transport_offset + 12] >> 4) * 4
                job.payload_offset = job.transport_offset + tcp_len
            elif parsed.has_udp:
                job.payload_offset = job.transport_offset + 8
            if job.payload_offset < len(data):
                job.payload_length = len(data) - job.payload_offset
        return job

    def _write_output_packet(self, job):
        with self._output_lock:
            self._output.write_packet(job.ts_sec, job.ts_usec, job.data)

    def _output_loop(self):
        # Run until shutdown() *and* empty, so no forwarded packet is lost.
        while not (self.output_queue.is_shutdown() and self.output_queue.empty()):
            job = self.output_queue.pop(0.1)
            if job is not None:
                self._write_output_packet(job)

    def _handle_output(self, job, action):
        with self.stats.lock:
            if action == PacketAction.DROP:
                self.stats.dropped_packets += 1
                return
            self.stats.forwarded_packets += 1
        self.output_queue.push(job)

    # ========== Rule management ==========
    def block_ip(self, ip):
        if self.rule_manager:
            self.rule_manager.block_ip(ip)

    def unblock_ip(self, ip):
        if self.rule_manager:
            self.rule_manager.unblock_ip(ip)

    def block_app(self, app):
        """Accepts an AppType or an application name."""
        if isinstance(app, str):
            found = app_type_from_string(app)
            if found is None:
                err(f"[DPIEngine] Unknown app: {app}")
                return
            app = found
        if self.rule_manager:
            self.rule_manager.block_app(app)

    def unblock_app(self, app):
        if isinstance(app, str):
            app = app_type_from_string(app)
            if app is None:
                return
        if self.rule_manager:
            self.rule_manager.unblock_app(app)

    def block_domain(self, domain):
        if self.rule_manager:
            self.rule_manager.block_domain(domain)

    def unblock_domain(self, domain):
        if self.rule_manager:
            self.rule_manager.unblock_domain(domain)

    def load_rules(self, filename):
        return bool(self.rule_manager) and self.rule_manager.load_rules(filename)

    def save_rules(self, filename):
        return bool(self.rule_manager) and self.rule_manager.save_rules(filename)

    # ========== Reporting ==========
    def generate_report(self):
        s = self.stats
        lines = [
            "",
            "╔══════════════════════════════════════════════════════════════╗",
            "║                    DPI ENGINE STATISTICS                      ║",
            "╠══════════════════════════════════════════════════════════════╣",
            "║ PACKET STATISTICS                                             ║",
            f"║   Total Packets:      {s.total_packets:>12}                        ║",
            f"║   Total Bytes:        {s.total_bytes:>12}                        ║",
            f"║   TCP Packets:        {s.tcp_packets:>12}                        ║",
            f"║   UDP Packets:        {s.udp_packets:>12}                        ║",
            "╠══════════════════════════════════════════════════════════════╣",
            "║ FILTERING STATISTICS                                          ║",
            f"║   Forwarded:          {s.forwarded_packets:>12}                        ║",
            f"║   Dropped/Blocked:    {s.dropped_packets:>12}                        ║",
        ]
        if s.total_packets > 0:
            drop_rate = 100.0 * s.dropped_packets / s.total_packets
            lines.append(f"║   Drop Rate:          {drop_rate:>11.2f}%                        ║")
        if self.lb_manager:
            lb = self.lb_manager.get_aggregated_stats()
            lines += [
                "╠══════════════════════════════════════════════════════════════╣",
                "║ LOAD BALANCER STATISTICS                                      ║",
                f"║   LB Received:        {lb.total_received:>12}                        ║",
                f"║   LB Dispatched:      {lb.total_dispatched:>12}                        ║",
            ]
        if self.fp_manager:
            fp = self.fp_manager.get_aggregated_stats()
            lines += [
                "╠══════════════════════════════════════════════════════════════╣",
                "║ FAST PATH STATISTICS                                          ║",
                f"║   FP Processed:       {fp.total_processed:>12}                        ║",
                f"║   FP Forwarded:       {fp.total_forwarded:>12}                        ║",
                f"║   FP Dropped:         {fp.total_dropped:>12}                        ║",
                f"║   Active Connections: {fp.total_connections:>12}                        ║",
            ]
        if self.rule_manager:
            rules = self.rule_manager.get_stats()
            lines += [
                "╠══════════════════════════════════════════════════════════════╣",
                "║ BLOCKING RULES                                                ║",
                f"║   Blocked IPs:        {rules.blocked_ips:>12}                        ║",
                f"║   Blocked Apps:       {rules.blocked_apps:>12}                        ║",
                f"║   Blocked Domains:    {rules.blocked_domains:>12}                        ║",
                f"║   Blocked Ports:      {rules.blocked_ports:>12}                        ║",
            ]
        lines.append("╚══════════════════════════════════════════════════════════════╝")
        return "\n".join(lines) + "\n"

    def generate_classification_report(self):
        return self.fp_manager.generate_classification_report() if self.fp_manager else ""

    def get_stats(self):
        return self.stats

    def print_status(self):
        out("\n--- Live Status ---")
        out(f"Packets: {self.stats.total_packets} | "
            f"Forwarded: {self.stats.forwarded_packets} | "
            f"Dropped: {self.stats.dropped_packets}")
        if self.fp_manager:
            out(f"Connections: {self.fp_manager.get_aggregated_stats().total_connections}")

    def is_running(self):
        return self._running
