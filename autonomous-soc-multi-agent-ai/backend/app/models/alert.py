from datetime import datetime, timezone

from sqlalchemy import DateTime, Float, Integer, String, Text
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

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc)
    )