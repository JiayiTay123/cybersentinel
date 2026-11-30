"""VirusTotal API v3 provider.

Implemented from the official documentation (docs.virustotal.com, reviewed
2026-11-30):

* Base URL ``https://www.virustotal.com/api/v3``; reports at
  ``GET /ip_addresses/{ip}``, ``GET /domains/{domain}`` and ``GET /files/{id}``
  (``id`` = MD5, SHA-1 or SHA-256).
* Authentication: the ``x-apikey`` request header.
* Public API limits: 4 requests/minute and 500 requests/day. The Public API
  must not be used in commercial products or services.
* Errors are JSON ``{"error": {"code": ..., "message": ...}}``; 404
  ``NotFoundError``, 401 ``AuthenticationRequiredError`` /
  ``WrongCredentialsError``, 403 ``ForbiddenError``, 429 ``QuotaExceededError``
  / ``TooManyRequestsError``, 503 ``TransientError``, 504
  ``DeadlineExceededError``.
* Objects carry ``attributes.last_analysis_stats`` (per-category engine counts),
  ``last_analysis_date`` (UTC Unix timestamp), ``reputation`` (community score,
  negative = malicious votes), ``tags``, ``total_votes`` and, for domains,
  ``categories`` (service name -> category).

Not documented, so not assumed: a URL format for VirusTotal's web report
pages (we cite the API's ``links.self`` instead) and ``Retry-After`` headers.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from cybersentinel import __version__
from cybersentinel.config import ConfigError
from cybersentinel.enrichment.base import make_result
from cybersentinel.enrichment.models import Assessment, EnrichmentResult, LookupStatus
from cybersentinel.enrichment.ratelimit import RateLimiter
from cybersentinel.ioc.models import Indicator, IndicatorType

BASE_URL = "https://www.virustotal.com/api/v3"
API_KEY_ENV = "VIRUSTOTAL_API_KEY"
PUBLIC_PER_MINUTE = 4
PUBLIC_PER_DAY = 500

_COLLECTIONS: dict[IndicatorType, str] = {
    IndicatorType.IPV4: "ip_addresses",
    IndicatorType.DOMAIN: "domains",
    IndicatorType.MD5: "files",
    IndicatorType.SHA1: "files",
    IndicatorType.SHA256: "files",
}

# Engine categories that represent an actual verdict. File reports also count
# engines that timed out, failed or could not handle the file type; those
# are kept in ``details`` but excluded from ``total_sources``.
_VERDICT_CATEGORIES = ("malicious", "suspicious", "harmless", "undetected")


class VirusTotalProvider:
    name = "virustotal"
    supported_types = frozenset(_COLLECTIONS)
    sends_data_externally = True

    def __init__(
        self,
        api_key: str,
        *,
        client: httpx.Client | None = None,
        rate_limiter: RateLimiter | None = None,
        timeout_seconds: float = 15.0,
    ) -> None:
        if not api_key.strip():
            raise ConfigError(f"{API_KEY_ENV} is empty")
        self._api_key = api_key.strip()
        self._client = client or httpx.Client(timeout=timeout_seconds)
        self._limiter = rate_limiter or RateLimiter(PUBLIC_PER_MINUTE, PUBLIC_PER_DAY)

    def __repr__(self) -> str:  # never expose the key in logs or tracebacks
        return "VirusTotalProvider(api_key=<redacted>)"

    @classmethod
    def from_env(cls, **kwargs: Any) -> VirusTotalProvider:
        key = os.environ.get(API_KEY_ENV, "")
        if not key.strip():
            raise ConfigError(
                f"{API_KEY_ENV} is not set. Create a free VirusTotal account, copy your "
                "API key, and put it in your environment or local .env file."
            )
        return cls(key, **kwargs)

    # -- lookup --------------------------------------------------------------

    def lookup(self, indicator: Indicator) -> EnrichmentResult:
        if indicator.type not in _COLLECTIONS:
            return self._result(indicator, LookupStatus.UNSUPPORTED, "type not supported")
        if not self._limiter.acquire():
            return self._result(
                indicator,
                LookupStatus.RATE_LIMITED,
                "local rate limit reached (public API: 4/minute, 500/day); try later",
            )

        url = f"{BASE_URL}/{_COLLECTIONS[indicator.type]}/{quote(indicator.value, safe='')}"
        headers = {"x-apikey": self._api_key, "accept": "application/json",
                   "user-agent": f"cybersentinel/{__version__}"}  # fmt: skip
        try:
            response = self._client.get(url, headers=headers)
        except httpx.TimeoutException:
            return self._error(indicator, "request timed out")
        except httpx.HTTPError:
            return self._error(indicator, "network error contacting VirusTotal")

        return self._interpret(indicator, response)

    def _interpret(self, indicator: Indicator, response: httpx.Response) -> EnrichmentResult:
        status = response.status_code
        if status == 200:
            try:
                return self._parse_report(indicator, response.json())
            except (ValueError, KeyError, TypeError):
                return self._error(indicator, "unexpected response format from VirusTotal")

        code = _error_code(response)
        if status == 404:
            return self._result(
                indicator,
                LookupStatus.NOT_FOUND,
                "VirusTotal has no record of this indicator; unknown is not the same as benign",
            )
        if status == 429:
            return self._result(
                indicator, LookupStatus.RATE_LIMITED, f"VirusTotal quota exceeded ({code})"
            )
        if status in (401, 403):
            return self._error(indicator, f"authentication/permission error ({code}); check key")
        if status >= 500:
            return self._error(indicator, f"VirusTotal server error ({code}); retry later")
        return self._error(indicator, f"request rejected by VirusTotal ({status} {code})")

    def _parse_report(self, indicator: Indicator, document: dict[str, Any]) -> EnrichmentResult:
        data = document["data"]
        attributes: dict[str, Any] = data["attributes"]
        reference = data.get("links", {}).get("self")
        stats = attributes.get("last_analysis_stats")
        details = {
            key: attributes[key]
            for key in ("reputation", "total_votes", "last_analysis_stats")
            if key in attributes
        }
        tags = [str(t) for t in attributes.get("tags", [])]
        categories = sorted({str(c) for c in (attributes.get("categories") or {}).values()})
        analysed_at = _epoch(attributes.get("last_analysis_date"))

        if not isinstance(stats, dict):
            return self._result(
                indicator,
                LookupStatus.FOUND,
                "VirusTotal has a record but no analysis results",
                tags=tags,
                categories=categories,
                reference=reference,
                details=details,
            )

        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        total = sum(int(stats.get(c, 0)) for c in _VERDICT_CATEGORIES)
        when = f" (last analysed {analysed_at:%Y-%m-%d})" if analysed_at else ""
        return self._result(
            indicator,
            LookupStatus.FOUND,
            f"VirusTotal: {malicious} of {total} engines reported malicious, "
            f"{suspicious} suspicious{when}",
            assessment=Assessment.FLAGGED if malicious + suspicious else Assessment.NOT_FLAGGED,
            detections=malicious,
            suspicious=suspicious,
            total_sources=total,
            tags=tags,
            categories=categories,
            provider_last_analysis=analysed_at,
            reference=reference,
            details=details,
        )

    # -- helpers -------------------------------------------------------------

    def _result(
        self, indicator: Indicator, status: LookupStatus, summary: str, **fields: Any
    ) -> EnrichmentResult:
        return make_result(indicator, self.name, status, summary, **fields)

    def _error(self, indicator: Indicator, message: str) -> EnrichmentResult:
        return self._result(
            indicator, LookupStatus.ERROR, f"lookup failed: {message}", error=message
        )


def _error_code(response: httpx.Response) -> str:
    """Return VirusTotal's documented error code, or a generic label."""
    try:
        code = response.json()["error"]["code"]
    except (ValueError, KeyError, TypeError):
        return "unknown error"
    # Only echo short identifier-like codes, never free-form provider text.
    return code if isinstance(code, str) and code.isalnum() and len(code) <= 64 else "unknown error"


def _epoch(value: Any) -> datetime | None:
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        try:
            return datetime.fromtimestamp(value, tz=UTC)
        except (OverflowError, OSError, ValueError):
            return None
    return None
