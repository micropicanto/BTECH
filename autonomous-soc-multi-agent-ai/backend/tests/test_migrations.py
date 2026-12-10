from sqlalchemy import create_engine, inspect, text

from app.db.migrations import migrate_incident_ai_metadata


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
