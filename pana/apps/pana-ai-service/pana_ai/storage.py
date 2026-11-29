from __future__ import annotations
import json
from datetime import datetime, timezone
from sqlalchemy import Column, DateTime, Float, Integer, String, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


class Base(DeclarativeBase):
    pass


class AlertRecord(Base):
    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    category = Column(String(64), nullable=False)
    severity = Column(String(16), nullable=False)
    confidence = Column(Float, nullable=False)
    summary = Column(Text, nullable=False)
    evidence_json = Column(Text, nullable=False)
    recommendations_json = Column(Text, nullable=False)


class AnalyticsStore:
    def __init__(self, database_url: str):
        connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
        self.engine = create_engine(database_url, connect_args=connect_args)
        Base.metadata.create_all(self.engine)
        self.SessionLocal = sessionmaker(bind=self.engine, autoflush=False, autocommit=False)

    def save_alert(
        self,
        category: str,
        severity: str,
        confidence: float,
        summary: str,
        evidence: dict,
        recommendations: list[str],
    ) -> int:
        with self.SessionLocal() as db:  # type: Session
            row = AlertRecord(
                category=category,
                severity=severity,
                confidence=confidence,
                summary=summary,
                evidence_json=json.dumps(evidence),
                recommendations_json=json.dumps(recommendations),
            )
            db.add(row)
            db.commit()
            db.refresh(row)
            return row.id

    def list_alerts(self, limit: int = 50) -> list[dict]:
        with self.SessionLocal() as db:
            rows = (
                db.query(AlertRecord)
                .order_by(AlertRecord.id.desc())
                .limit(limit)
                .all()
            )
            return [
                {
                    "id": r.id,
                    "created_at": r.created_at.isoformat() if r.created_at else None,
                    "category": r.category,
                    "severity": r.severity,
                    "confidence": r.confidence,
                    "summary": r.summary,
                    "evidence": json.loads(r.evidence_json),
                    "recommendations": json.loads(r.recommendations_json),
                    "advisory_only": True,
                }
                for r in rows
            ]

