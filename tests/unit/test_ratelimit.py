import pytest

from cybersentinel.enrichment.ratelimit import RateLimiter


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def limiter(clock: FakeClock, **kwargs: object) -> RateLimiter:
    return RateLimiter(clock=clock, sleep=clock.sleep, **kwargs)  # type: ignore[arg-type]


def test_calls_within_limit_do_not_wait() -> None:
    clock = FakeClock()
    rl = limiter(clock, per_minute=4)
    assert all(rl.acquire() for _ in range(4))
    assert clock.slept == []


def test_fifth_call_waits_for_window() -> None:
    clock = FakeClock()
    rl = limiter(clock, per_minute=4)
    for _ in range(4):
        rl.acquire()
        clock.now += 5  # calls at t=0, 5, 10, 15
    assert rl.acquire()
    assert clock.slept == [pytest.approx(40.0)]  # first call leaves window at t=60


def test_window_slides() -> None:
    clock = FakeClock()
    rl = limiter(clock, per_minute=2)
    rl.acquire()
    rl.acquire()
    clock.now += 61
    assert rl.acquire()
    assert clock.slept == []


def test_refuses_instead_of_waiting_too_long() -> None:
    clock = FakeClock()
    rl = limiter(clock, per_minute=1, max_wait_seconds=10)
    rl.acquire()
    assert not rl.acquire()
    assert clock.slept == []


def test_daily_limit() -> None:
    clock = FakeClock()
    rl = limiter(clock, per_minute=100, per_day=3)
    assert [rl.acquire() for _ in range(4)] == [True, True, True, False]


def test_invalid_configuration() -> None:
    with pytest.raises(ValueError, match="per_minute"):
        RateLimiter(0)
