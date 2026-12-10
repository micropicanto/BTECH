from sqlalchemy import Engine, inspect, text


_INCIDENT_AI_COLUMNS = {
    "ai_provider": "VARCHAR(32)",
    "ai_model": "VARCHAR(128)",
    "investigation_mode": "VARCHAR(32)",
    "inference_status": "VARCHAR(32)",
    "ai_analysis": "TEXT",
}


def migrate_incident_ai_metadata(engine: Engine) -> None:
    if engine.dialect.name == "postgresql":
        with engine.begin() as connection:
            for name, column_type in _INCIDENT_AI_COLUMNS.items():
                connection.execute(
                    text(
                        f"ALTER TABLE incidents ADD COLUMN IF NOT EXISTS "
                        f"{name} {column_type}"
                    )
                )
        return

    with engine.begin() as connection:
        existing = {
            column["name"]
            for column in inspect(connection).get_columns("incidents")
        }
        for name, column_type in _INCIDENT_AI_COLUMNS.items():
            if name not in existing:
                connection.execute(
                    text(f"ALTER TABLE incidents ADD COLUMN {name} {column_type}")
                )
