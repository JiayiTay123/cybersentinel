"""VirusTotal provider tests. No network access: every response comes from an
httpx.MockTransport. Response bodies are synthetic but follow the structure
documented at docs.virustotal.com (data.id/type/attributes/links)."""

from collections.abc import Callable
from typing import Any

import httpx
import pytest

from cybersentinel.config import ConfigError
from cybersentinel.enrichment import Assessment, LookupStatus
from cybersentinel.enrichment.ratelimit import RateLimiter
from cybersentinel.enrichment.virustotal import BASE_URL, VirusTotalProvider
from cybersentinel.ioc import validate_domain, validate_hash, validate_ipv4

FAKE_KEY = "test-key-not-real"

Handler = Callable[[httpx.Request], httpx.Response]


def provider(handler: Handler, limiter: RateLimiter | None = None) -> VirusTotalProvider:
    client = httpx.Client(transport=httpx.MockTransport(handler))
    return VirusTotalProvider(
        FAKE_KEY,
        client=client,
        rate_limiter=limiter or RateLimiter(1000, sleep=lambda _: None),
    )


def report(object_type: str, object_id: str, **attributes: Any) -> dict[str, Any]:
    collection = {"ip_address": "ip_addresses", "domain": "domains", "file": "files"}[object_type]
    return {
        "data": {
            "id": object_id,
            "type": object_type,
            "attributes": attributes,
            "links": {"self": f"{BASE_URL}/{collection}/{object_id}"},
        }
    }


def error(status: int, code: str) -> Handler:
    return lambda request: httpx.Response(status, json={"error": {"code": code, "message": "x"}})


STATS = {"harmless": 60, "malicious": 5, "suspicious": 1, "undetected": 24, "timeout": 2}


# --- requests --------------------------------------------------------------


@pytest.mark.parametrize(
    ("indicator", "path"),
    [
        (validate_ipv4("8.8.8.8"), "/api/v3/ip_addresses/8.8.8.8"),
        (validate_domain("evil-site.com"), "/api/v3/domains/evil-site.com"),
        (
            validate_hash("44d88612fea8a8f36de82e1278abb02f"),
            "/api/v3/files/44d88612fea8a8f36de82e1278abb02f",
        ),
    ],
)
def test_request_uses_documented_endpoint_and_auth_header(indicator: Any, path: str) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(404, json={"error": {"code": "NotFoundError", "message": ""}})

    provider(handler).lookup(indicator)
    [request] = seen
    assert request.method == "GET"
    assert request.url.host == "www.virustotal.com"
    assert request.url.scheme == "https"
    assert request.url.path == path
    assert request.headers["x-apikey"] == FAKE_KEY


# --- successful reports ----------------------------------------------------


def test_ip_report_is_normalised() -> None:
    body = report(
        "ip_address",
        "8.8.8.8",
        last_analysis_stats=STATS,
        last_analysis_date=1_795_000_000,
        reputation=-12,
        tags=["scanner"],
        total_votes={"harmless": 1, "malicious": 4},
    )
    result = provider(lambda r: httpx.Response(200, json=body)).lookup(validate_ipv4("8.8.8.8"))
    assert result.provider == "virustotal"
    assert result.status is LookupStatus.FOUND
    assert result.assessment is Assessment.FLAGGED
    assert (result.detections, result.suspicious, result.total_sources) == (5, 1, 90)
    assert result.tags == ["scanner"]
    assert result.details["reputation"] == -12
    assert result.details["last_analysis_stats"]["timeout"] == 2  # kept as evidence
    assert result.provider_last_analysis is not None
    assert result.reference == f"{BASE_URL}/ip_addresses/8.8.8.8"
    assert "5 of 90 engines reported malicious" in result.summary


def test_domain_categories_are_collected() -> None:
    body = report(
        "domain",
        "evil-site.com",
        last_analysis_stats={**STATS, "malicious": 0, "suspicious": 0},
        categories={"Vendor A": "phishing", "Vendor B": "phishing", "Vendor C": "parked"},
    )
    result = provider(lambda r: httpx.Response(200, json=body)).lookup(
        validate_domain("evil-site.com")
    )
    assert result.assessment is Assessment.NOT_FLAGGED
    assert result.categories == ["parked", "phishing"]


def test_file_stats_exclude_non_verdict_categories_from_total() -> None:
    stats = {
        "harmless": 0,
        "malicious": 60,
        "suspicious": 0,
        "undetected": 10,
        "type-unsupported": 5,
        "failure": 1,
        "timeout": 1,
        "confirmed-timeout": 0,
    }
    body = report("file", "275a" + "0" * 60, last_analysis_stats=stats)
    result = provider(lambda r: httpx.Response(200, json=body)).lookup(
        validate_hash("44d88612fea8a8f36de82e1278abb02f")
    )
    assert (result.detections, result.total_sources) == (60, 70)


def test_record_without_analysis_is_unknown() -> None:
    body = report("domain", "new-site.com", tags=[])
    result = provider(lambda r: httpx.Response(200, json=body)).lookup(
        validate_domain("new-site.com")
    )
    assert result.status is LookupStatus.FOUND
    assert result.assessment is Assessment.UNKNOWN


# --- failures --------------------------------------------------------------


@pytest.mark.parametrize(
    ("handler", "status", "fragment"),
    [
        (error(404, "NotFoundError"), LookupStatus.NOT_FOUND, "not the same as benign"),
        (error(401, "WrongCredentialsError"), LookupStatus.ERROR, "WrongCredentialsError"),
        (error(401, "AuthenticationRequiredError"), LookupStatus.ERROR, "check key"),
        (error(403, "ForbiddenError"), LookupStatus.ERROR, "ForbiddenError"),
        (error(429, "QuotaExceededError"), LookupStatus.RATE_LIMITED, "QuotaExceededError"),
        (error(429, "TooManyRequestsError"), LookupStatus.RATE_LIMITED, "quota"),
        (error(503, "TransientError"), LookupStatus.ERROR, "retry later"),
        (error(504, "DeadlineExceededError"), LookupStatus.ERROR, "server error"),
        (error(400, "InvalidArgumentError"), LookupStatus.ERROR, "400 InvalidArgumentError"),
        (lambda r: httpx.Response(500, text="<html>oops</html>"), LookupStatus.ERROR, "unknown"),
        (lambda r: httpx.Response(200, text="not json"), LookupStatus.ERROR, "unexpected"),
        (lambda r: httpx.Response(200, json={"data": []}), LookupStatus.ERROR, "unexpected"),
    ],
)
def test_http_failures_map_to_statuses(
    handler: Handler, status: LookupStatus, fragment: str
) -> None:
    result = provider(handler).lookup(validate_ipv4("8.8.8.8"))
    assert result.status is status
    assert result.assessment is Assessment.UNKNOWN
    assert fragment in result.summary


def test_provider_error_text_is_not_echoed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"error": {"code": "Bad Code <script>", "message": "m"}})

    result = provider(handler).lookup(validate_ipv4("8.8.8.8"))
    assert "<script>" not in result.summary


@pytest.mark.parametrize(
    ("exc", "fragment"),
    [
        (httpx.ConnectTimeout("t"), "timed out"),
        (httpx.ConnectError("c"), "network error"),
    ],
)
def test_network_failures_become_errors(exc: Exception, fragment: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise exc

    result = provider(handler).lookup(validate_ipv4("8.8.8.8"))
    assert result.status is LookupStatus.ERROR
    assert fragment in result.summary


# --- key handling and rate limits ------------------------------------------


def test_api_key_is_never_in_repr_or_results() -> None:
    p = provider(error(401, "WrongCredentialsError"))
    assert FAKE_KEY not in repr(p)
    assert FAKE_KEY not in p.lookup(validate_ipv4("8.8.8.8")).model_dump_json()


def test_missing_key_is_a_configuration_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    with pytest.raises(ConfigError, match="VIRUSTOTAL_API_KEY is not set"):
        VirusTotalProvider.from_env()
    with pytest.raises(ConfigError):
        VirusTotalProvider("   ")


def test_local_daily_limit_stops_requests_before_sending() -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return error(404, "NotFoundError")(request)

    p = provider(handler, RateLimiter(10, per_day=1, sleep=lambda _: None))
    assert p.lookup(validate_ipv4("8.8.8.8")).status is LookupStatus.NOT_FOUND
    assert p.lookup(validate_ipv4("1.1.1.1")).status is LookupStatus.RATE_LIMITED
    assert len(calls) == 1
