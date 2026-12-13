from sqlalchemy import Engine, inspect, text


_INCIDENT_AI_COLUMNS = {
    "ai_provider": "VARCHAR(32)",
    "ai_model": "VARCHAR(128)",
    "investigation_mode": "VARCHAR(32)",
    "inference_status": "VARCHAR(32)",
    "ai_analysis": "TEXT",
}

_ALERT_TRIAGE_COLUMNS = {
    "triage_classifier": "VARCHAR(32)",
    "triage_model_id": "VARCHAR(160)",
    "triage_model_revision": "VARCHAR(64)",
    "triage_inference_mode": "VARCHAR(32)",
    "triage_inference_status": "VARCHAR(32)",
    "triage_score": "FLOAT",
    "triage_candidates": "JSON",
    "triage_uncertain": "BOOLEAN",
    "investigation_routed": "BOOLEAN",
    "routing_reason": "TEXT",
    "triage_latency_ms": "FLOAT",
    "rule_baseline_category": "VARCHAR(100)",
    "rule_baseline_priority": "VARCHAR(20)",
    "rule_baseline_score": "FLOAT",
    "rule_baseline_reason": "TEXT",
    "source_event_id": "VARCHAR(128)",
    "auto_investigation_status": "VARCHAR(32)",
}

_INCIDENT_LANGGRAPH_COLUMNS = {
    "investigation_id": "VARCHAR(64)",
    "orchestration_engine": "VARCHAR(32)",
    "graph_path": "TEXT",
    "execution_trace": "TEXT",
    "human_review_required": "BOOLEAN",
    "risk_rationale": "TEXT",
}


def _add_missing_columns(engine: Engine, table_name: str, columns: dict) -> None:
    with engine.begin() as connection:
        existing = {
            column["name"]
            for column in inspect(connection).get_columns(table_name)
        }
        for name, column_type in columns.items():
            if name in existing:
                continue
            connection.execute(
                text(
                    f"ALTER TABLE {table_name} ADD COLUMN "
                    f"{name} {column_type}"
                )
            )


def migrate_incident_ai_metadata(engine: Engine) -> None:
    _add_missing_columns(engine, "incidents", _INCIDENT_AI_COLUMNS)


def _migration_applied(engine: Engine, version: str) -> bool:
    with engine.connect() as connection:
        return connection.scalar(
            text(
                "SELECT version FROM schema_migrations "
                "WHERE version = :version"
            ),
            {"version": version},
        ) is not None


def _record_migration(engine: Engine, version: str) -> None:
    with engine.begin() as connection:
        if engine.dialect.name == "sqlite":
            connection.execute(
                text(
                    "INSERT OR IGNORE INTO schema_migrations (version) "
                    "VALUES (:version)"
                ),
                {"version": version},
            )
        else:
            connection.execute(
                text(
                    "INSERT INTO schema_migrations (version) VALUES (:version) "
                    "ON CONFLICT (version) DO NOTHING"
                ),
                {"version": version},
            )


def migrate_database(engine: Engine) -> None:
    with engine.begin() as connection:
        connection.execute(
            text(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "version VARCHAR(64) PRIMARY KEY, "
                "applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)"
            )
        )

    if not _migration_applied(engine, "0001_incident_ai_metadata"):
        migrate_incident_ai_metadata(engine)
        _record_migration(engine, "0001_incident_ai_metadata")

    if not _migration_applied(engine, "0002_slm_alert_triage"):
        _add_missing_columns(engine, "alerts", _ALERT_TRIAGE_COLUMNS)
        with engine.begin() as connection:
            connection.execute(
                text(
                    "CREATE UNIQUE INDEX IF NOT EXISTS "
                    "uq_alerts_source_event_id "
                    "ON alerts (source, source_event_id)"
                )
            )
        _record_migration(engine, "0002_slm_alert_triage")

    if not _migration_applied(engine, "0003_langgraph_execution_trace"):
        _add_missing_columns(
            engine,
            "incidents",
            _INCIDENT_LANGGRAPH_COLUMNS,
        )
        _record_migration(engine, "0003_langgraph_execution_trace")

    if not _migration_applied(engine, "0004_retrieval_snapshot"):
        _add_missing_columns(engine, "incidents", {"retrieval_snapshot":"TEXT"})
        _record_migration(engine, "0004_retrieval_snapshot")
