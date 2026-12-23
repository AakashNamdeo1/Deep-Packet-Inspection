"""Load balancer threads (port of load_balancer.h / .cpp).

Reader -> LB queues -> LB threads -> FP queues -> FP threads

The same hash picks the LB and then the FP, so a flow always reaches the
same FP. (It also means that with 2 LBs x 2 FPs only FP0 and FP3 get work.
That is how the original behaves.)
"""

import threading
from typing import NamedTuple

from .compat import die, out
from .dpi_types import five_tuple_hash
from .thread_safe_queue import ThreadSafeQueue


class LBStats(NamedTuple):
    packets_received: int
    packets_dispatched: int
    per_fp_packets: list


class AggregatedStats(NamedTuple):
    total_received: int
    total_dispatched: int


def pick(flow, choices, skip=1):
    """hash(flow) % len(choices)."""
    if not choices:  # --lbs 0 / --fps 0: the C++ program crashes here too
        die("Floating point exception", 136)
    return (five_tuple_hash(flow)//skip) % len(choices)


class LoadBalancer:
    def __init__(self, lb_id, fp_queues, fp_start_id):
        self.lb_id = lb_id
        self.fp_start_id = fp_start_id
        self.input_queue = ThreadSafeQueue(10000)
        self._fp_queues = fp_queues
        self._packets_received = 0
        self._packets_dispatched = 0
        self._per_fp_counts = [0] * len(fp_queues)
        self._running = False
        self._thread = None
        self.num_lbs = 1

    def start(self):
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        out(f"[LB{self.lb_id}] Started (serving FP{self.fp_start_id}-"
            f"FP{self.fp_start_id + len(self._fp_queues) - 1})")

    def stop(self):
        if not self._running:
            return
        self._running = False
        self.input_queue.shutdown()
        self._thread.join()
        out(f"[LB{self.lb_id}] Stopped")

    def is_running(self):
        return self._running

    def _run(self):
        # Drain the queue before exiting. C++ always empties it during the
        # engine's short sleep; Python is slower and must not lose packets.
        while self._running or not self.input_queue.empty():
            job = self.input_queue.pop(0.1)
            if job is None:
                continue
            self._packets_received += 1
            index = pick(job.tuple, self._fp_queues, self.num_lbs)
            self._fp_queues[index].push(job)
            self._packets_dispatched += 1
            self._per_fp_counts[index] += 1

    def get_stats(self):
        return LBStats(self._packets_received, self._packets_dispatched,
                       list(self._per_fp_counts))


class LBManager:
    def __init__(self, num_lbs, fps_per_lb, fp_queues):
        self._lbs = []
        for lb_id in range(num_lbs):
            start = lb_id * fps_per_lb
            queues = [fp_queues[start + i] for i in range(fps_per_lb)]
            self._lbs.append(LoadBalancer(lb_id, queues, start))
            self._lbs[-1].num_lbs = num_lbs
        out(f"[LBManager] Created {num_lbs} load balancers, {fps_per_lb} FPs each")

    def start_all(self):
        for lb in self._lbs:
            lb.start()

    def stop_all(self):
        for lb in self._lbs:
            lb.stop()

    def get_lb_for_packet(self, flow):
        return self._lbs[pick(flow, self._lbs)]

    def get_lb(self, index):
        return self._lbs[index]

    def get_num_lbs(self):
        return len(self._lbs)

    def get_aggregated_stats(self):
        stats = [lb.get_stats() for lb in self._lbs]
        return AggregatedStats(sum(s.packets_received for s in stats),
                               sum(s.packets_dispatched for s in stats))
