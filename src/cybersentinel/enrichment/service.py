"""Coordinate providers, cache and safety checks for enrichment.

``Enricher`` is what the CLI (and later the API) calls. For each indicator
and provider it:

1. skips types the provider does not support,
2. refuses to send private IPs / reserved domains to external providers,
3. answers from the cache when a fresh definitive result exists,
4. otherwise calls the provider (respecting a per-run lookup budget),
5. converts any unexpected provider exception into an ``error`` result.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Sequence

from cybersentinel.enrichment.base import (
    ThreatIntelProvider,
    external_lookup_blocked_reason,
    make_result,
)
from cybersentinel.enrichment.cache import EnrichmentCache
from cybersentinel.enrichment.models import EnrichmentResult, LookupStatus
from cybersentinel.ioc.models import Indicator

logger = logging.getLogger(__name__)


class Enricher:
    def __init__(
        self,
        providers: Sequence[ThreatIntelProvider],
        cache: EnrichmentCache | None = None,
        *,
        max_lookups: int | None = None,
    ) -> None:
        """
        Args:
            max_lookups: Upper bound on provider calls (cache hits are free),
                protecting small API quotas. ``None`` means unlimited.
        """
        self.providers = list(providers)
        self.cache = cache
        self.max_lookups = max_lookups
        self.lookups_made = 0

    def enrich(self, indicator: Indicator) -> list[EnrichmentResult]:
        return [self._enrich_one(provider, indicator) for provider in self.providers]

    def enrich_many(self, indicators: Iterable[Indicator]) -> list[EnrichmentResult]:
        results: list[EnrichmentResult] = []
        for indicator in indicators:
            results.extend(self.enrich(indicator))
        return results

    def _enrich_one(self, provider: ThreatIntelProvider, indicator: Indicator) -> EnrichmentResult:
        if indicator.type not in provider.supported_types:
            return make_result(
                indicator,
                provider.name,
                LookupStatus.UNSUPPORTED,
                f"{provider.name} does not support {indicator.type.value} lookups",
            )
        if provider.sends_data_externally:
            reason = external_lookup_blocked_reason(indicator)
            if reason:
                return make_result(indicator, provider.name, LookupStatus.SKIPPED, reason)

        if self.cache is not None:
            cached = self.cache.get(provider.name, indicator)
            if cached is not None:
                return cached

        if self.max_lookups is not None and self.lookups_made >= self.max_lookups:
            return make_result(
                indicator,
                provider.name,
                LookupStatus.SKIPPED,
                f"per-run lookup budget of {self.max_lookups} reached",
            )

        self.lookups_made += 1
        try:
            result = provider.lookup(indicator)
        except Exception:  # a provider bug must not abort the investigation
            logger.exception("provider %s raised during lookup", provider.name)
            return make_result(
                indicator,
                provider.name,
                LookupStatus.ERROR,
                "provider failed unexpectedly; see logs",
                error="unexpected provider error",
            )

        if self.cache is not None:
            self.cache.put(result)
        return result
