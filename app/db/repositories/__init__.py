"""Modular repository classes for Supabase PostgreSQL tables."""

from app.db.repositories.findings import FindingsRepository
from app.db.repositories.scan_logs import ScanLogsRepository
from app.db.repositories.scans import ScansRepository
from app.db.repositories.score_breakdowns import ScoreBreakdownsRepository

__all__ = [
    "FindingsRepository",
    "ScanLogsRepository",
    "ScansRepository",
    "ScoreBreakdownsRepository",
]
