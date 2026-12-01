"""Cooperative CLI termination between bounded cycles, never research consent."""
from functools import wraps
import signal
import time


class Shutdown:
    def __init__(self):
        self.requested = False

    def request(self, signum, frame):
        # Only assign a flag inside the Python signal handler; no locks or I/O.
        self.requested = True

    def wait(self, seconds):
        deadline = time.monotonic() + seconds
        while not self.requested:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(0.1, remaining))
        return self.requested


def shutdown_main(function):
    """Install/restore signal handlers for the lifetime of a main-thread CLI."""
    @wraps(function)
    def run():
        shutdown = Shutdown()
        previous = {}
        try:
            for signum in (signal.SIGTERM, signal.SIGINT):
                previous[signum] = signal.signal(signum, shutdown.request)
            return function(shutdown)
        finally:
            for signum, handler in previous.items():
                signal.signal(signum, handler)
    return run
