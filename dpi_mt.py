#!/usr/bin/env python3
"""Multi-threaded DPI engine (port of src/dpi_mt.cpp).

Architecture: Reader -> LB threads -> FP threads -> Output
"""

import sys
import threading
import time
from collections import Counter
from dataclasses import dataclass

from dpi.basic_rules import BlockingRules
from dpi.compat import err, init_process, out, stoi
from dpi.dpi_types import (AppType, FiveTuple, app_type_to_string, parse_ip,
                           sni_to_app_type)
from dpi.load_balancer import pick
from dpi.packet_parser import PacketParser
from dpi.pcap_reader import PcapReader, PcapWriter
from dpi.sni_extractor import HTTPHostExtractor, SNIExtractor
from dpi.thread_safe_queue import ThreadSafeQueue
from dpi.compat import check_paths, check_threads


@dataclass
class Packet:
    """Self-contained packet job."""
    id: int
    ts_sec: int
    ts_usec: int
    tuple: FiveTuple
    data: bytes
    tcp_flags: int
    payload_offset: int
    payload_length: int


@dataclass
class FlowEntry:
    tuple: FiveTuple
    app_type: AppType = AppType.UNKNOWN
    sni: str = ""
    packets: int = 0
    bytes: int = 0
    blocked: bool = False
    classified: bool = False


class Stats:
    """Thread-safe statistics."""

    def __init__(self):
        self.lock = threading.Lock()
        self.total_packets = 0
        self.total_bytes = 0
        self.forwarded = 0
        self.dropped = 0
        self.tcp_packets = 0
        self.udp_packets = 0
        self.app_counts = Counter()
        self.detected_snis = {}

    def record(self, app, sni, blocked):
        with self.lock:
            self.app_counts[app] += 1
            if sni:
                self.detected_snis[sni] = app
            if blocked:
                self.dropped += 1
            else:
                self.forwarded += 1


class Worker:
    """A thread fed by its own input queue."""

    def __init__(self):
        self.queue = ThreadSafeQueue()
        self._running = False
        self._thread = None

    def start(self):
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        self.queue.shutdown()
        if self._thread:
            self._thread.join()

    def _run(self):
        # Drain the queue before exiting. C++ always empties it during the
        # 500 ms sleep; Python is slower and must not lose packets.
        while self._running or not self.queue.empty():
            pkt = self.queue.pop(0.1)
            if pkt is not None:
                self.handle(pkt)

    def handle(self, pkt):
        raise NotImplementedError


class FastPath(Worker):
    def __init__(self, rules, stats, output_queue):
        super().__init__()
        self._rules = rules
        self._stats = stats
        self._output_queue = output_queue
        self._flows = {}
        self.processed = 0

    def handle(self, pkt):
        self.processed += 1
        flow = self._flows.get(pkt.tuple)
        if flow is None:
            flow = self._flows[pkt.tuple] = FlowEntry(pkt.tuple)
        flow.packets += 1
        flow.bytes += len(pkt.data)

        if not flow.classified:
            self._classify_flow(pkt, flow)
        if not flow.blocked:
            flow.blocked = self._rules.is_blocked(pkt.tuple.src_ip, flow.app_type, flow.sni)

        self._stats.record(flow.app_type, flow.sni, flow.blocked)
        if not flow.blocked:
            self._output_queue.push(pkt)

    @staticmethod
    def _classify_flow(pkt, flow):
        dst_port = pkt.tuple.dst_port

        # SNI for HTTPS
        if dst_port == 443 and pkt.payload_length > 5:
            sni = SNIExtractor.extract(pkt.data[pkt.payload_offset:])
            if sni is not None:
                flow.sni = sni
                flow.app_type = sni_to_app_type(sni)
                flow.classified = True
                return

        # HTTP Host header
        if dst_port == 80 and pkt.payload_length > 10:
            host = HTTPHostExtractor.extract(pkt.data[pkt.payload_offset:])
            if host is not None:
                flow.sni = host
                flow.app_type = sni_to_app_type(host)
                flow.classified = True
                return

        # DNS
        if dst_port == 53 or pkt.tuple.src_port == 53:
            flow.app_type = AppType.DNS
            flow.classified = True
            return

        # Port-based fallback (not "classified": an SNI may still arrive)
        if dst_port == 443:
            flow.app_type = AppType.HTTPS
        elif dst_port == 80:
            flow.app_type = AppType.HTTP


class LoadBalancer(Worker):
    def __init__(self, fps, num_lbs):
        super().__init__()
        self._fps = fps
        self._num_lbs = num_lbs
        self.dispatched = 0

    def handle(self, pkt):
        self._fps[pick(pkt.tuple, self._fps, self._num_lbs)].queue.push(pkt)
        self.dispatched += 1


@dataclass
class Config:
    num_lbs: int = 2
    fps_per_lb: int = 2


class DPIEngine:
    def __init__(self, config):
        total_fps = config.num_lbs * config.fps_per_lb

        out()
        out("╔══════════════════════════════════════════════════════════════╗")
        out("║              DPI ENGINE v2.0 (Multi-threaded)                 ║")
        out("╠══════════════════════════════════════════════════════════════╣")
        out(f"║ Load Balancers: {config.num_lbs:>2}    FPs per LB: {config.fps_per_lb:>2}"
            f"    Total FPs: {total_fps:>2}     ║")
        out("╚══════════════════════════════════════════════════════════════╝\n")

        self.rules = BlockingRules()
        self.stats = Stats()
        self.output_queue = ThreadSafeQueue()
        self.fps = [FastPath(self.rules, self.stats, self.output_queue)
                    for _ in range(total_fps)]
        # Each LB manages its own slice of the FPs
        self.lbs = []
        for lb in range(config.num_lbs):
            start = lb * config.fps_per_lb
            self.lbs.append(LoadBalancer(
                [self.fps[start + i] for i in range(config.fps_per_lb)]))

    def process(self, input_file, output_file):
        reader = PcapReader()
        if not reader.open(input_file):
            return False
        try:
            output = PcapWriter(output_file)
        except (OSError, ValueError):
            err("Cannot open output file")
            return False
        output.write_header(reader.global_header)

        for worker in self.fps + self.lbs:
            worker.start()

        output_running = threading.Event()
        output_running.set()

        def write_output():
            while output_running.is_set() or not self.output_queue.empty():
                pkt = self.output_queue.pop(0.05)
                if pkt is not None:
                    output.write_packet(pkt.ts_sec, pkt.ts_usec, pkt.data)

        output_thread = threading.Thread(target=write_output, daemon=True)
        output_thread.start()

        out("[Reader] Processing packets...")
        pkt_id = 0
        while True:
            raw = reader.read_next_packet()
            if raw is None:
                break
            parsed = PacketParser.parse(raw)
            if parsed is None:
                continue
            if not parsed.has_ip or not (parsed.has_tcp or parsed.has_udp):
                continue
            pkt = self._make_packet(pkt_id, raw, parsed)
            pkt_id += 1

            with self.stats.lock:
                self.stats.total_packets += 1
                self.stats.total_bytes += len(pkt.data)
                if parsed.has_tcp:
                    self.stats.tcp_packets += 1
                elif parsed.has_udp:
                    self.stats.udp_packets += 1

            self.lbs[pick(pkt.tuple, self.lbs)].queue.push(pkt)

        out(f"[Reader] Done reading {pkt_id} packets")
        reader.close()

        time.sleep(0.5)  # wait for queues to drain
        for worker in self.lbs + self.fps:
            worker.stop()

        output_running.clear()
        self.output_queue.shutdown()
        output_thread.join()
        output.close()

        self._print_report()
        return True

    @staticmethod
    def _make_packet(pkt_id, raw, parsed):
        data = raw.data
        flow = FiveTuple(parse_ip(parsed.src_ip), parse_ip(parsed.dest_ip),
                         parsed.src_port, parsed.dest_port, parsed.protocol)
        offset = 14  # Ethernet
        length = 0
        if len(data) > 14:
            offset += (data[14] & 0x0F) * 4
            if parsed.has_tcp and offset + 12 < len(data):
                offset += (data[offset + 12] >> 4) * 4
            elif parsed.has_udp:
                offset += 8
            length = max(len(data) - offset, 0)
        return Packet(pkt_id, raw.header.ts_sec, raw.header.ts_usec, flow, data,
                      parsed.tcp_flags, offset, length)

    def _print_report(self):
        s = self.stats
        out()
        out("╔══════════════════════════════════════════════════════════════╗")
        out("║                      PROCESSING REPORT                        ║")
        out("╠══════════════════════════════════════════════════════════════╣")
        out(f"║ Total Packets:      {s.total_packets:>12}                           ║")
        out(f"║ Total Bytes:        {s.total_bytes:>12}                           ║")
        out(f"║ TCP Packets:        {s.tcp_packets:>12}                           ║")
        out(f"║ UDP Packets:        {s.udp_packets:>12}                           ║")
        out("╠══════════════════════════════════════════════════════════════╣")
        out(f"║ Forwarded:          {s.forwarded:>12}                           ║")
        out(f"║ Dropped:            {s.dropped:>12}                           ║")

        out("╠══════════════════════════════════════════════════════════════╣")
        out("║ THREAD STATISTICS                                             ║")
        for i, lb in enumerate(self.lbs):
            out(f"║   LB{i} dispatched:   {lb.dispatched:>12}                           ║")
        for i, fp in enumerate(self.fps):
            out(f"║   FP{i} processed:    {fp.processed:>12}                           ║")

        out("╠══════════════════════════════════════════════════════════════╣")
        out("║                   APPLICATION BREAKDOWN                       ║")
        out("╠══════════════════════════════════════════════════════════════╣")
        total = s.total_packets
        for app, count in s.app_counts.most_common():  # sorted by count
            pct = 100.0 * count / total if total > 0 else 0.0
            bar = "#" * int(pct / 5)
            out(f"║ {app_type_to_string(app):<15}{count:>8} {pct:>5.1f}% {bar:<20}  ║")
        out("╚══════════════════════════════════════════════════════════════╝")

        if s.detected_snis:
            out("\n[Detected Domains/SNIs]")
            for sni, app in s.detected_snis.items():
                out(f"  - {sni} -> {app_type_to_string(app)}")


def print_usage(program):
    out(f"""
DPI Engine v2.0 - Multi-threaded Deep Packet Inspection
========================================================

Usage: {program} <input.pcap> <output.pcap> [options]

Options:
  --block-ip <ip>        Block source IP
  --block-app <app>      Block application (YouTube, Facebook, etc.)
  --block-domain <dom>   Block domain (substring match)
  --lbs <n>              Number of load balancer threads (default: 2)
  --fps <n>              FP threads per LB (default: 2)

Example:
  {program} capture.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50""")


def main(argv):
    if len(argv) < 3:
        print_usage(argv[0])
        return 1

    input_file, output_file = argv[1], argv[2]
    check_paths=(input_file, output_file)
    config = Config()
    block_ips, block_apps, block_domains = [], [], []
    lists = {"--block-ip": block_ips, "--block-app": block_apps,
             "--block-domain": block_domains}

    i = 3
    while i < len(argv):
        arg = argv[i]
        if i + 1 < len(argv) and (arg in lists or arg in ("--lbs", "--fps")):
            i += 1
            if arg == "--lbs":
                config.num_lbs = stoi(argv[i])
            elif arg == "--fps":
                config.fps_per_lb = stoi(argv[i])
            else:
                lists[arg].append(argv[i])
        i += 1

    check_threads(config.num_lbs, config.fps_per_lb)
    engine = DPIEngine(config)
    for ip in block_ips:
        engine.rules.block_ip(ip)
    for app in block_apps:
        engine.rules.block_app(app)
    for domain in block_domains:
        engine.rules.block_domain(domain)

    if not engine.process(input_file, output_file):
        return 1

    out(f"\nOutput written to: {output_file}")
    return 0


if __name__ == "__main__":
    init_process()
    sys.exit(main(sys.argv))
