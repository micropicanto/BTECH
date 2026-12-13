import os
from urllib.parse import urlsplit

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.core.config import settings


database_url = settings.database_url
if os.environ.get("VERCEL_ENV") == "preview":
    # Dedicated autonomous-soc-preview project, direct and pooled compute hostnames.
    preview_hosts = {
        "ep-orange-wave-bi9rdkfv.c-5.ap-southeast-1.aws.neon.tech",
        "ep-orange-wave-bi9rdkfv-pooler.c-5.ap-southeast-1.aws.neon.tech",
    }
    parsed = urlsplit(database_url)
    if parsed.hostname not in preview_hosts or parsed.path != "/neondb":
        raise RuntimeError("Preview database isolation check failed before application startup")
if database_url.startswith("postgres://"):
    database_url = database_url.replace(
        "postgres://", "postgresql+psycopg://", 1
    )
elif database_url.startswith("postgresql://"):
    database_url = database_url.replace(
        "postgresql://", "postgresql+psycopg://", 1
    )

if os.environ.get("VERCEL") == "1" and database_url.startswith("sqlite"):
    raise RuntimeError(
        "Set DATABASE_URL to a persistent PostgreSQL database on Vercel."
    )

connect_args = {}
if database_url.startswith("sqlite"):
    connect_args = {
        "check_same_thread": False
    }


engine = create_engine(
    database_url,
    connect_args=connect_args,
    pool_pre_ping=True,
)


SessionLocal = sessionmaker(
    bind=engine,
    autocommit=False,
    autoflush=False
)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()
