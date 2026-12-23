"""Bounded blocking queue used between threads (port of thread_safe_queue.h)."""

import threading
from collections import deque


class ThreadSafeQueue:
    def __init__(self, max_size=10000):
        self._items = deque()
        self._max_size = max_size
        self._lock = threading.Lock()
        self._not_empty = threading.Condition(self._lock)
        self._not_full = threading.Condition(self._lock)
        self._shutdown = False

    def push(self, item):
        """Blocks while full. Does nothing after shutdown()."""
        with self._lock:
            while len(self._items) >= self._max_size and not self._shutdown:
                self._not_full.wait()
            if self._shutdown:
                return
            self._items.append(item)
            self._not_empty.notify()

    def try_push(self, item):
        with self._lock:
            if len(self._items) >= self._max_size or self._shutdown:
                return False
            self._items.append(item)
            self._not_empty.notify()
            return True

    def pop(self, timeout=None):
        """Next item, or None on timeout / when shut down and empty."""
        with self._lock:
            if not self._items and not self._shutdown:
                self._not_empty.wait_for(lambda: self._items or self._shutdown, timeout)
            if not self._items:
                return None
            item = self._items.popleft()
            self._not_full.notify()
            return item

    def empty(self):
        with self._lock:
            return not self._items

    def size(self):
        with self._lock:
            return len(self._items)

    def shutdown(self):
        """Wake up all waiting threads."""
        with self._lock:
            self._shutdown = True
            self._not_empty.notify_all()
            self._not_full.notify_all()

    def is_shutdown(self):
        with self._lock:
            return self._shutdown
