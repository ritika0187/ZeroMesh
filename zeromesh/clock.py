"""Clock abstraction so the same code runs in real time (web demo) and in
virtual time (fast, deterministic benchmarks)."""
import time


class Clock:
    """Real wall-clock time."""

    def now(self) -> float:
        return time.time()

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)


class VirtualClock(Clock):
    """Manually advanced clock used by the simulator."""

    def __init__(self, start: float | None = None):
        self.t = time.time() if start is None else float(start)

    def now(self) -> float:
        return self.t

    def set(self, t: float) -> None:
        if t > self.t:
            self.t = t

    def advance(self, dt: float) -> None:
        self.t += dt

    def sleep(self, seconds: float) -> None:
        self.advance(seconds)
