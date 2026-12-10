from datetime import datetime, timezone

from typing import Any

from sqlalchemy import Boolean, DateTime, Float, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.database import Base


class Alert(Base):

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        index=True
    )

    source: Mapped[str] = mapped_column(
        String(100),
        default="unknown"
    )

    raw_message: Mapped[str] = mapped_column(
        Text
    )

    alert_type: Mapped[str] = mapped_column(
        String(100),
        default="Unknown"
    )

    priority: Mapped[str] = mapped_column(
        String(20),
        default="LOW"
    )

    confidence: Mapped[float] = mapped_column(
        Float,
        default=0.0
    )

    status: Mapped[str] = mapped_column(
        String(30),
        default="triaged"
    )

    reason: Mapped[str] = mapped_column(
        Text,
        default=""
    )

    triage_classifier: Mapped[str | None] = mapped_column(
        String(32),
        nullable=True,
    )

    triage_model_id: Mapped[str | None] = mapped_column(
        String(160),
        nullable=True,
    )

    triage_model_revision: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    triage_inference_mode: Mapped[str | None] = mapped_column(
        String(32),
        nullable=True,
    )

    triage_inference_status: Mapped[str | None] = mapped_column(
        String(32),
        nullable=True,
    )

    triage_score: Mapped[float | None] = mapped_column(
        Float,
        nullable=True,
    )

    triage_candidates: Mapped[list[dict[str, Any]] | None] = mapped_column(
        JSON,
        nullable=True,
    )

    triage_uncertain: Mapped[bool | None] = mapped_column(
        Boolean,
        nullable=True,
    )

    investigation_routed: Mapped[bool | None] = mapped_column(
        Boolean,
        nullable=True,
    )

    routing_reason: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    triage_latency_ms: Mapped[float | None] = mapped_column(
        Float,
        nullable=True,
    )

    rule_baseline_category: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True,
    )

    rule_baseline_priority: Mapped[str | None] = mapped_column(
        String(20),
        nullable=True,
    )

    rule_baseline_score: Mapped[float | None] = mapped_column(
        Float,
        nullable=True,
    )

    rule_baseline_reason: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    source_event_id: Mapped[str | None] = mapped_column(
        String(128),
        nullable=True,
    )

    auto_investigation_status: Mapped[str | None] = mapped_column(
        String(32),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc)
    )