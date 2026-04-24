import time

from sqlalchemy import Column, Float, Integer, String, Text, Boolean
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    request_id = Column(String(32), unique=True, index=True)
    timestamp = Column(Float, default=time.time)
    user_id = Column(String(128), nullable=True)

    input_text = Column(Text, default="")
    output_text = Column(Text, default="")

    input_safe = Column(Boolean, default=True)
    output_safe = Column(Boolean, default=True)
    input_categories = Column(String(512), default="")
    output_categories = Column(String(512), default="")

    pii_found_input = Column(Integer, default=0)
    pii_found_output = Column(Integer, default=0)
    pii_types = Column(String(512), default="")

    blocked = Column(Boolean, default=False)
    block_reason = Column(String(512), default="")

    latency_ms = Column(Float, default=0.0)
    llm_model = Column(String(128), default="")


class RedTeamRun(Base):
    __tablename__ = "redteam_runs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    report_id = Column(String(32), unique=True, index=True)
    timestamp = Column(Float, default=time.time)
    total_attacks = Column(Integer, default=0)
    total_bypasses = Column(Integer, default=0)
    attack_success_rate = Column(Float, default=0.0)
    report_json = Column(Text, default="{}")
