# Database schema

CyberSentinel stores alerts, indicators, enrichment history, detection rules
and results, investigations and reports in a relational database through
SQLAlchemy 2.0. SQLite is the default (`CYBERSENTINEL_DATABASE_URL`,
default `sqlite:///cybersentinel.db`), so no database server is needed.

```mermaid
erDiagram
    alerts ||--o{ alert_indicators : "has"
    indicators ||--o{ alert_indicators : "seen in"
    indicators ||--o{ enrichment_results : "looked up as"
    investigations ||--o{ investigation_alerts : "contains"
    alerts ||--o{ investigation_alerts : "part of"
    investigations ||--o{ detection_results : "produced"
    alerts ||--o{ detection_results : "about"
    detection_rules ||--o{ detection_results : "triggered"
    investigations ||--o{ reports : "documented by"

    alerts {
        string id PK "UUID assigned by CyberSentinel"
        string source_alert_id "ID in the originating system"
        datetime timestamp "indexed, UTC"
        string source "indexed"
        string severity "indexed (as reported)"
        string title
        string host "indexed"
        string user "indexed"
        string process_name
        string command_line
        string source_ip
        string destination_ip
        json raw "original event, unmodified"
        string fingerprint UK "SHA-256 of the original event"
        json ingestion_notes
    }
    indicators {
        string id PK
        string type "ipv4 | domain | md5 | sha1 | sha256"
        string value "unique with type"
        string ip_scope
        string validation_status
        datetime first_observed
        datetime last_observed
    }
    alert_indicators {
        string alert_id PK,FK
        string indicator_id PK,FK
        json fields "alert fields it appeared in"
        bool defanged
    }
    enrichment_results {
        string id PK
        string indicator_id FK
        string provider
        string status
        string assessment
        int detections
        int total_sources
        json details
        datetime looked_up_at
    }
    detection_rules {
        string id PK "e.g. CS-WIN-001"
        string title
        string severity
        json requirements
        json attack_mappings
    }
    detection_results {
        string id PK
        string investigation_id FK
        string alert_id FK
        string rule_id FK
        string severity
        string confidence
        json evidence
        string explanation
    }
    investigations {
        string id PK
        string title
        string status "open | analyzed"
        datetime created_at
        datetime analyzed_at
        json analysis "latest full analysis"
    }
    investigation_alerts {
        string investigation_id PK,FK
        string alert_id PK,FK
        datetime added_at
    }
    reports {
        string id PK
        string investigation_id FK
        string format "json | markdown"
        datetime generated_at
        text content
        string sha256
    }
```

## Design decisions

- **Real columns for what is filtered, JSON for nested evidence.** Host,
  user, severity, source and timestamp are indexed columns. The original
  event, findings' evidence and the full analysis are JSON, stored exactly as
  the domain models produce them.
- **Idempotent import.** `alerts.fingerprint` is unique, so re-importing the
  same original event returns the stored alert instead of a duplicate.
- **Shared indicators.** `indicators (type, value)` is unique. The
  `alert_indicators` association records which fields each indicator came
  from and whether it was defanged; `first_observed`/`last_observed` track
  activity time across alerts.
- **Enrichment history.** Every lookup is kept with its provider and time.
  A definitive result under 24 hours old is reused instead of calling the
  provider again (unless forced).
- **Integrity.** Foreign keys are declared, and enforced on SQLite
  (`PRAGMA foreign_keys=ON`). Linking a non-existent alert fails.
- **Rules are snapshotted** into `detection_rules` at startup, so stored
  findings keep a valid reference to the rule metadata.
- **Reports are stored with their SHA-256**, so a downloaded report can be
  checked against the stored copy.
- **No secrets** are stored in the database; API keys come only from the
  environment.

## Queries and injection

All queries are SQLAlchemy expressions with bound parameters; no SQL is
assembled from strings. A test passes a classic `' OR '1'='1` value as a
filter and checks that it matches nothing.

## Migrations

Tables are created on startup (`Base.metadata.create_all`). Alembic
migrations will be introduced the first time the schema changes after a
release, so existing databases can be upgraded in place. Until then, delete
the local database file to recreate it with a new schema.
