"""Reverse DNS lookup helper with strict timeout enforcement."""

from __future__ import annotations

import queue
import socket
import threading


def reverse_dns(ip: str, timeout: float = 3.0) -> str:
    """Perform a reverse DNS PTR lookup for an IP with a bounded timeout.

    Returns the resolved hostname, or an empty string if resolution fails
    or exceeds `timeout` seconds.
    """
    result_queue: queue.Queue[str] = queue.Queue(maxsize=1)

    def _resolve() -> None:
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            result_queue.put(hostname or "")
        except (socket.herror, socket.gaierror, OSError):
            result_queue.put("")

    worker = threading.Thread(target=_resolve, daemon=True)
    worker.start()
    worker.join(timeout=max(0.1, float(timeout)))

    if not result_queue.empty():
        return result_queue.get_nowait()
    return ""
