import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from cybersentinel.enrichment import (
    Assessment,
    Enricher,
    EnrichmentCache,
    EnrichmentResult,
    LookupStatus,
    MockProvider,
    external_lookup_blocked_reason,
)
from cybersentinel.enrichment.base import make_result
from cybersentinel.ioc import (
    Indicator,
    IndicatorType,
    validate_domain,
    validate_hash,
    validate_ipv4,
)

EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f"


class CountingProvider:
    """Test double that records calls and returns a configurable status."""

    name = "counting"
    supported_types = frozenset({IndicatorType.IPV4, IndicatorType.DOMAIN})

    def __init__(self, status: LookupStatus = LookupStatus.FOUND, *, external: bool = True) -> None:
        self.status = status
        self.sends_data_externally = external
        self.calls: list[Indicator] = []

    def lookup(self, indicator: Indicator) -> EnrichmentResult:
        self.calls.append(indicator)
        return make_result(indicator, self.name, self.status, "test result")


class ExplodingProvider(CountingProvider):
    def lookup(self, indicator: Indicator) -> EnrichmentResult:
        raise RuntimeError("boom")


GLOBAL_IP = validate_ipv4("8.8.8.8")
PRIVATE_IP = validate_ipv4("10.0.0.5")


# --- mock provider ---------------------------------------------------------


def test_mock_flags_known_indicator_with_evidence() -> None:
    result = MockProvider.from_file().lookup(validate_hash(EICAR_MD5.upper()))
    assert result.provider == "mock"
    assert result.status is LookupStatus.FOUND
    assert result.assessment is Assessment.FLAGGED
    assert (result.detections, result.total_sources) == (60, 72)
    assert result.summary.startswith("[mock data]")
    assert result.looked_up_at.tzinfo is not None


def test_mock_found_without_detections_is_not_flagged() -> None:
    result = MockProvider.from_file().lookup(validate_ipv4("203.0.113.50"))
    assert result.status is LookupStatus.FOUND
    assert result.assessment is Assessment.NOT_FLAGGED


def test_mock_unknown_indicator_is_unknown_not_benign() -> None:
    result = MockProvider.from_file().lookup(validate_domain("never-seen.example"))
    assert result.status is LookupStatus.NOT_FOUND
    assert result.assessment is Assessment.UNKNOWN
    assert "not the same as benign" in result.summary


def test_mock_suspicious_only_counts_as_flagged() -> None:
    result = MockProvider.from_file().lookup(validate_domain("pay-portal.example"))
    assert (result.detections, result.suspicious) == (0, 2)
    assert result.assessment is Assessment.FLAGGED


def test_mock_rejects_malformed_data_file(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"records": [{"type": "ipv4", "value": "1.2.3.4"}]}))
    with pytest.raises(ValueError, match=r"bad\.json"):
        MockProvider.from_file(bad)


# --- external lookup safety ------------------------------------------------


@pytest.mark.parametrize(
    ("indicator", "blocked"),
    [
        (validate_ipv4("8.8.8.8"), False),
        (validate_ipv4("10.0.0.5"), True),
        (validate_ipv4("127.0.0.1"), True),
        (validate_ipv4("198.51.100.7"), True),  # documentation range
        (validate_domain("evil-site.com"), False),
        (validate_domain("pay-portal.example"), True),
        (validate_domain("www.example.com"), True),
        (validate_domain("notexample.com"), False),
        (validate_domain("thing.test"), True),
        (validate_hash(EICAR_MD5), False),
    ],
)
def test_external_lookup_blocking(indicator: Indicator, blocked: bool) -> None:
    assert (external_lookup_blocked_reason(indicator) is not None) is blocked


# --- enricher --------------------------------------------------------------


def test_private_ip_is_never_sent_to_external_provider() -> None:
    provider = CountingProvider()
    [result] = Enricher([provider]).enrich(PRIVATE_IP)
    assert result.status is LookupStatus.SKIPPED
    assert "private" in result.summary
    assert provider.calls == []


def test_local_provider_may_see_private_ip() -> None:
    provider = CountingProvider(external=False)
    Enricher([provider]).enrich(PRIVATE_IP)
    assert provider.calls == [PRIVATE_IP]


def test_unsupported_type_not_sent() -> None:
    provider = CountingProvider()
    [result] = Enricher([provider]).enrich(validate_hash(EICAR_MD5))
    assert result.status is LookupStatus.UNSUPPORTED
    assert provider.calls == []


def test_cache_prevents_repeat_lookup() -> None:
    provider = CountingProvider()
    enricher = Enricher([provider], EnrichmentCache())
    first = enricher.enrich(GLOBAL_IP)[0]
    second = enricher.enrich(GLOBAL_IP)[0]
    assert len(provider.calls) == 1
    assert not first.from_cache
    assert second.from_cache
    assert second.looked_up_at == first.looked_up_at  # original lookup time kept


@pytest.mark.parametrize("status", [LookupStatus.ERROR, LookupStatus.RATE_LIMITED])
def test_failures_are_not_cached(status: LookupStatus) -> None:
    provider = CountingProvider(status)
    enricher = Enricher([provider], EnrichmentCache())
    enricher.enrich(GLOBAL_IP)
    enricher.enrich(GLOBAL_IP)
    assert len(provider.calls) == 2


def test_lookup_budget_limits_provider_calls_but_not_cache_hits() -> None:
    provider = CountingProvider()
    enricher = Enricher([provider], EnrichmentCache(), max_lookups=1)
    enricher.enrich(GLOBAL_IP)
    [budget_hit] = enricher.enrich(validate_ipv4("1.1.1.1"))
    [cached] = enricher.enrich(GLOBAL_IP)
    assert budget_hit.status is LookupStatus.SKIPPED
    assert "budget" in budget_hit.summary
    assert cached.from_cache
    assert len(provider.calls) == 1


def test_provider_exception_becomes_error_result() -> None:
    [result] = Enricher([ExplodingProvider()]).enrich(GLOBAL_IP)
    assert result.status is LookupStatus.ERROR
    assert result.assessment is Assessment.UNKNOWN
    assert "boom" not in result.summary  # internal details stay in logs


def test_enrich_many_uses_every_provider() -> None:
    providers = [CountingProvider(external=False), MockProvider.from_file()]
    results = Enricher(providers).enrich_many([GLOBAL_IP, validate_ipv4("198.51.100.77")])
    assert [(r.provider, r.indicator.value) for r in results] == [
        ("counting", "8.8.8.8"),
        ("mock", "8.8.8.8"),
        ("counting", "198.51.100.77"),
        ("mock", "198.51.100.77"),
    ]


# --- cache -----------------------------------------------------------------


def test_cache_entries_expire() -> None:
    cache = EnrichmentCache(ttl=timedelta(hours=1))
    result = make_result(GLOBAL_IP, "p", LookupStatus.FOUND, "x")
    stored = datetime(2026, 11, 30, 10, 0, tzinfo=UTC)
    assert cache.put(result, now=stored)
    assert cache.get("p", GLOBAL_IP, now=stored + timedelta(minutes=59)) is not None
    assert cache.get("p", GLOBAL_IP, now=stored + timedelta(minutes=61)) is None


def test_cache_is_per_provider() -> None:
    cache = EnrichmentCache()
    cache.put(make_result(GLOBAL_IP, "a", LookupStatus.FOUND, "x"))
    assert cache.get("b", GLOBAL_IP) is None


def test_cache_persists_to_file(tmp_path: Path) -> None:
    path = tmp_path / "cache.sqlite"
    first = EnrichmentCache(path)
    first.put(make_result(GLOBAL_IP, "p", LookupStatus.NOT_FOUND, "x"))
    first.close()
    reopened = EnrichmentCache(path).get("p", GLOBAL_IP)
    assert reopened is not None
    assert reopened.status is LookupStatus.NOT_FOUND


def test_cache_handles_hostile_indicator_values() -> None:
    cache = EnrichmentCache()
    odd = Indicator(type=IndicatorType.DOMAIN, value="x'); DROP TABLE enrichment_cache;--")
    cache.put(make_result(odd, "p", LookupStatus.FOUND, "x"))
    assert cache.get("p", odd) is not None
    assert cache.get("p", GLOBAL_IP) is None
