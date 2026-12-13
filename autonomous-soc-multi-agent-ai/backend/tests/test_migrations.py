from sqlalchemy import create_engine, inspect, text

from app.db.migrations import migrate_database, migrate_incident_ai_metadata


def test_ai_metadata_migration_preserves_existing_incidents():
    engine = create_engine("sqlite://")
    with engine.begin() as connection:
        connection.execute(
            text(
                "CREATE TABLE incidents "
                "(id INTEGER PRIMARY KEY, verdict VARCHAR(30))"
            )
        )
        connection.execute(
            text("INSERT INTO incidents (id, verdict) VALUES (1, 'REQUIRES_REVIEW')")
        )

    migrate_incident_ai_metadata(engine)
    migrate_incident_ai_metadata(engine)

    with engine.connect() as connection:
        row = connection.execute(
            text("SELECT id, verdict FROM incidents WHERE id = 1")
        ).one()
        columns = {
            column["name"]
            for column in inspect(connection).get_columns("incidents")
        }

    assert row == (1, "REQUIRES_REVIEW")
    assert {
        "ai_provider",
        "ai_model",
        "investigation_mode",
        "inference_status",
        "ai_analysis",
    }.issubset(columns)
    engine.dispose()


def test_versioned_triage_migration_preserves_existing_alerts():
    engine = create_engine("sqlite://")
    with engine.begin() as connection:
        connection.execute(
            text(
                "CREATE TABLE alerts "
                "(id INTEGER PRIMARY KEY, source VARCHAR(100), raw_message TEXT)"
            )
        )
        connection.execute(
            text(
                "CREATE TABLE incidents "
                "(id INTEGER PRIMARY KEY, verdict VARCHAR(30))"
            )
        )
        connection.execute(
            text(
                "INSERT INTO alerts (id, source, raw_message) "
                "VALUES (7, 'legacy', 'keep this alert')"
            )
        )
        connection.execute(
            text(
                "INSERT INTO incidents (id, verdict) "
                "VALUES (9, 'REQUIRES_REVIEW')"
            )
        )

    migrate_database(engine)
    migrate_database(engine)

    with engine.connect() as connection:
        alert = connection.execute(
            text("SELECT id, source, raw_message FROM alerts WHERE id = 7")
        ).one()
        incident = connection.execute(
            text("SELECT id, verdict FROM incidents WHERE id = 9")
        ).one()
        applied = connection.execute(
            text("SELECT version FROM schema_migrations ORDER BY version")
        ).scalars().all()
        alert_columns = {
            column["name"]
            for column in inspect(connection).get_columns("alerts")
        }

    assert alert == (7, "legacy", "keep this alert")
    assert incident == (9, "REQUIRES_REVIEW")
    assert applied == [
        "0001_incident_ai_metadata",
        "0002_slm_alert_triage",
        "0003_langgraph_execution_trace",
        "0004_retrieval_snapshot",
    ]
    assert {
        "triage_model_id",
        "triage_candidates",
        "investigation_routed",
        "source_event_id",
        "auto_investigation_status",
    }.issubset(alert_columns)
    with engine.connect() as connection:
        incident_columns = {
            column["name"]
            for column in inspect(connection).get_columns("incidents")
        }
    assert {
        "investigation_id",
        "orchestration_engine",
        "graph_path",
        "execution_trace",
        "human_review_required",
        "risk_rationale",
    }.issubset(incident_columns)
    engine.dispose()
