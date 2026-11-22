"""The cache protocol the SDK keeps keys, answers and event ids in, and an in-memory cache.

Pass any object with these four methods as ``cache=`` to share state between the processes of
your app (Redis, memcached, Django's cache…). Values are JSON-compatible (dicts, lists,
strings, numbers), so any serialising backend works. ``add`` must be atomic across the
processes sharing the cache: it is what makes :class:`nine.EventDeduplicator` process each
event once.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from typing import Any, Protocol, runtime_checkable

__all__ = ["Cache", "MemoryCache"]


@runtime_checkable
class Cache(Protocol):
    """Key-value store with expiry. ``ttl`` is in seconds; ``None`` keeps the value until evicted."""

    def get(self, key: str) -> Any | None:
        """The value, or ``None`` when the key is absent or expired."""
        ...

    def set(self, key: str, value: Any, ttl: int | None = None) -> None:
        """Stores ``value`` (replacing any previous one)."""
        ...

    def delete(self, key: str) -> None:
        """Removes the key (no error when it is absent)."""
        ...

    def add(self, key: str, value: Any, ttl: int | None = None) -> bool:
        """Stores ``value`` only when the key is absent or expired; True when it stored it.

        Must be atomic for every process that shares the cache.
        """
        ...


class MemoryCache:
    """Thread-safe in-process :class:`Cache` with expiry and a size limit (least recently used go first).

    Fine for one process (tests, a single worker, a long-running service). With several
    processes, each has its own copy: use a shared cache instead.
    """

    def __init__(self, max_size: int = 10_000) -> None:
        self._max = max(1, int(max_size))
        self._items: OrderedDict[str, tuple[Any, float | None]] = OrderedDict()
        self._lock = threading.Lock()

    def _live(self, key: str, now: float) -> tuple[Any, float | None] | None:
        item = self._items.get(key)
        if item is None:
            return None
        if item[1] is not None and item[1] <= now:
            del self._items[key]
            return None
        return item

    def _store(self, key: str, value: Any, ttl: int | None, now: float) -> None:
        if ttl is not None and ttl <= 0:
            self._items.pop(key, None)
            return
        self._items[key] = (value, None if ttl is None else now + ttl)
        self._items.move_to_end(key)
        while len(self._items) > self._max:
            self._items.popitem(last=False)

    def get(self, key: str) -> Any | None:
        with self._lock:
            item = self._live(key, time.monotonic())
            if item is None:
                return None
            self._items.move_to_end(key)
            return item[0]

    def set(self, key: str, value: Any, ttl: int | None = None) -> None:
        with self._lock:
            self._store(key, value, ttl, time.monotonic())

    def delete(self, key: str) -> None:
        with self._lock:
            self._items.pop(key, None)

    def add(self, key: str, value: Any, ttl: int | None = None) -> bool:
        with self._lock:
            now = time.monotonic()
            if self._live(key, now) is not None:
                return False
            if ttl is not None and ttl <= 0:
                return False
            self._store(key, value, ttl, now)
            return True

    def clear(self) -> None:
        """Forgets everything."""
        with self._lock:
            self._items.clear()

    def __len__(self) -> int:
        with self._lock:
            now = time.monotonic()
            for key in list(self._items):
                self._live(key, now)
            return len(self._items)
