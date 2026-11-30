"""Client-side rate limiting so we stay inside a provider's published quota.

Exceeding a quota makes the provider reject requests (HTTP 429) and, for
public API keys, may breach its terms. Waiting a few seconds locally is
better than burning requests that are certain to fail.
"""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable


class RateLimiter:
    """Sliding-window limiter: at most ``per_minute`` calls in any 60 s window,
    and at most ``per_day`` calls during the life of this object."""

    WINDOW_SECONDS = 60.0

    def __init__(
        self,
        per_minute: int,
        per_day: int | None = None,
        *,
        max_wait_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if per_minute < 1:
            raise ValueError("per_minute must be at least 1")
        self.per_minute = per_minute
        self.per_day = per_day
        self.max_wait_seconds = max_wait_seconds
        self._clock = clock
        self._sleep = sleep
        self._recent: deque[float] = deque()
        self.calls_made = 0

    def acquire(self) -> bool:
        """Block until a call is allowed. Returns ``False`` (without waiting)
        if the daily allowance is used up or the wait would exceed
        ``max_wait_seconds``."""
        if self.per_day is not None and self.calls_made >= self.per_day:
            return False
        now = self._clock()
        while self._recent and now - self._recent[0] >= self.WINDOW_SECONDS:
            self._recent.popleft()
        if len(self._recent) >= self.per_minute:
            wait = self.WINDOW_SECONDS - (now - self._recent[0])
            if wait > self.max_wait_seconds:
                return False
            self._sleep(wait)
            now = self._clock()
            self._recent.popleft()
        self._recent.append(now)
        self.calls_made += 1
        return True
