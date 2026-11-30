"""A small SQLite cache for enrichment results.

Caching matters for threat intelligence because free API tiers allow only a
few lookups per minute, and the same indicator often appears in many alerts.

Only definitive answers (``found`` / ``not_found``) are cached. Errors and
rate-limit responses are not, so a temporary failure is retried next time.
Entries expire after a TTL because reputation changes over time.

The standard-library ``sqlite3`` module is used with parameterised queries
only. (The application database in a later milestone uses SQLAlchemy.)
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cybersentinel.enrichment.models import EnrichmentResult, LookupStatus
from cybersentinel.ioc.models import Indicator

CACHEABLE = frozenset({LookupStatus.FOUND, LookupStatus.NOT_FOUND})

_SCHEMA = """
CREATE TABLE IF NOT EXISTS enrichment_cache (
    provider        TEXT NOT NULL,
    indicator_type  TEXT NOT NULL,
    indicator_value TEXT NOT NULL,
    stored_at       TEXT NOT NULL,
    result_json     TEXT NOT NULL,
    PRIMARY KEY (provider, indicator_type, indicator_value)
)
"""


class EnrichmentCache:
    def __init__(self, path: str | Path = ":memory:", ttl: timedelta = timedelta(hours=24)) -> None:
        self.ttl = ttl
        self._db = sqlite3.connect(str(path))
        self._db.execute(_SCHEMA)
        self._db.commit()

    def close(self) -> None:
        self._db.close()

    def get(
        self, provider: str, indicator: Indicator, *, now: datetime | None = None
    ) -> EnrichmentResult | None:
        row = self._db.execute(
            "SELECT stored_at, result_json FROM enrichment_cache "
            "WHERE provider = ? AND indicator_type = ? AND indicator_value = ?",
            (provider, indicator.type.value, indicator.value),
        ).fetchone()
        if row is None:
            return None
        stored_at = datetime.fromisoformat(row[0])
        if (now or datetime.now(UTC)) - stored_at > self.ttl:
            return None
        try:
            result = EnrichmentResult.model_validate_json(row[1])
        except ValueError:
            return None  # unreadable entry: treat as a miss and overwrite later
        return result.model_copy(update={"from_cache": True})

    def put(self, result: EnrichmentResult, *, now: datetime | None = None) -> bool:
        """Store ``result`` if it is cacheable. Returns whether it was stored."""
        if result.status not in CACHEABLE:
            return False
        self._db.execute(
            "INSERT OR REPLACE INTO enrichment_cache VALUES (?, ?, ?, ?, ?)",
            (
                result.provider,
                result.indicator.type.value,
                result.indicator.value,
                (now or datetime.now(UTC)).isoformat(),
                result.model_dump_json(),
            ),
        )
        self._db.commit()
        return True
