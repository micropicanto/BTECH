from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.database import Base


class Incident(Base):

    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        index=True
    )

    alert_id: Mapped[int] = mapped_column(
        Integer,
        index=True
    )

    verdict: Mapped[str] = mapped_column(
        String(30),
        default="UNKNOWN"
    )

    risk_level: Mapped[str] = mapped_column(
        String(20),
        default="MEDIUM"
    )

    summary: Mapped[str] = mapped_column(
        Text,
        default=""
    )

    recommendation: Mapped[str] = mapped_column(
        Text,
        default=""
    )

    evidence: Mapped[str] = mapped_column(
        Text,
        default="[]"
    )

    ai_provider: Mapped[str | None] = mapped_column(
        String(32),
        nullable=True,
    )

    ai_model: Mapped[str | None] = mapped_column(
        String(128),
        nullable=True,
    )

    investigation_mode: Mapped[str | None] = mapped_column(
        String(32),
        nullable=True,
    )

    inference_status: Mapped[str | None] = mapped_column(
        String(32),
        nullable=True,
    )

    ai_analysis: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    investigation_id: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    orchestration_engine: Mapped[str | None] = mapped_column(
        String(32),
        nullable=True,
    )

    graph_path: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    retrieval_snapshot: Mapped[str | None] = mapped_column(Text, nullable=True)

    execution_trace: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    human_review_required: Mapped[bool | None] = mapped_column(
        Boolean,
        nullable=True,
    )

    risk_rationale: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc)
    )