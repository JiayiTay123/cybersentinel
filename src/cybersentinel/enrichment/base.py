"""The provider interface and checks shared by all providers."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Protocol

from cybersentinel.enrichment.models import EnrichmentResult, LookupStatus
from cybersentinel.ioc.models import Indicator, IndicatorType, IPScope

# RFC 2606 / RFC 6761 names that can never be real internet infrastructure.
RESERVED_DOMAIN_SUFFIXES = ("example", "test", "invalid", "localhost")
RESERVED_SECOND_LEVEL = ("example.com", "example.net", "example.org")


class ThreatIntelProvider(Protocol):
    """Anything that can look up an indicator.

    Implementations must never raise for expected failures (not found,
    rate limit, network error); they return a result with the right status.
    """

    name: str
    supported_types: frozenset[IndicatorType]
    sends_data_externally: bool

    def lookup(self, indicator: Indicator) -> EnrichmentResult: ...


def utc_now() -> datetime:
    return datetime.now(UTC)


def make_result(
    indicator: Indicator, provider: str, status: LookupStatus, summary: str, **fields: object
) -> EnrichmentResult:
    """Build a result stamped with the current time."""
    return EnrichmentResult.model_validate(
        {
            "indicator": indicator,
            "provider": provider,
            "status": status,
            "summary": summary,
            "looked_up_at": utc_now(),
            **fields,
        }
    )


def external_lookup_blocked_reason(indicator: Indicator) -> str | None:
    """Return why an indicator must not be sent to an external service, if so.

    Private IPs and reserved domains reveal internal network details and can
    never appear in public threat intelligence, so sending them would only
    leak information and waste quota.
    """
    if indicator.type is IndicatorType.IPV4 and indicator.ip_scope is not IPScope.GLOBAL:
        scope = indicator.ip_scope.value if indicator.ip_scope else "non-global"
        return f"{scope} address is not sent to external providers"
    if indicator.type is IndicatorType.DOMAIN:
        value = indicator.value
        if value.rsplit(".", 1)[-1] in RESERVED_DOMAIN_SUFFIXES or any(
            value == d or value.endswith("." + d) for d in RESERVED_SECOND_LEVEL
        ):
            return "reserved documentation/test domain is not sent to external providers"
    return None
