"""CRUD repository for the public.score_breakdowns table."""

from collections.abc import Sequence
from uuid import UUID

from app.db.client import execute_db_query
from app.db.models import (
    ScoreBreakdownCreateRecord,
    ScoreBreakdownRecord,
    ScoreBreakdownUpdateRecord,
)
from app.db.repositories.base import BaseRepository


class ScoreBreakdownsRepository(BaseRepository[ScoreBreakdownRecord]):
    """Data access methods for public.score_breakdowns."""

    table_name = "score_breakdowns"
    record_model = ScoreBreakdownRecord

    def create(self, payload: ScoreBreakdownCreateRecord) -> ScoreBreakdownRecord:
        """Insert a single category penalty breakdown row."""
        return self._insert_one("create_score_breakdown", payload)

    def upsert_many(
        self, payloads: Sequence[ScoreBreakdownCreateRecord]
    ) -> list[ScoreBreakdownRecord]:
        """Insert or update category breakdowns keyed by (scan_id, category)."""
        if not payloads:
            return []
        records = [item.model_dump(mode="json") for item in payloads]
        rows = execute_db_query(
            "upsert_score_breakdowns_bulk",
            lambda: (
                self._client.table(self.table_name)
                .upsert(records, on_conflict="scan_id,category")
                .execute()
            ),
        )
        return self._to_records(rows)

    def get_by_id(self, breakdown_id: UUID) -> ScoreBreakdownRecord | None:
        """Fetch a score breakdown row by UUID, or return None if not found."""
        return self._get_by_id("get_score_breakdown_by_id", breakdown_id)

    def list_by_scan(self, scan_id: UUID) -> list[ScoreBreakdownRecord]:
        """List all category breakdowns for a scan."""
        rows = execute_db_query(
            "list_score_breakdowns_by_scan",
            lambda: (
                self._client.table(self.table_name)
                .select("*")
                .eq("scan_id", str(scan_id))
                .order("category", desc=False)
                .execute()
            ),
        )
        return self._to_records(rows)

    def update(
        self, breakdown_id: UUID, payload: ScoreBreakdownUpdateRecord
    ) -> ScoreBreakdownRecord:
        """Update penalty or finding count on an existing breakdown row."""
        return self._update_by_id(
            "update_score_breakdown", breakdown_id, payload.to_update_dict()
        )

    def delete(self, breakdown_id: UUID) -> bool:
        """Delete a score breakdown row by UUID."""
        return self._delete_by_id("delete_score_breakdown", breakdown_id)

    def delete_by_scan(self, scan_id: UUID) -> int:
        """Delete all score breakdowns for a scan."""
        return self._delete_by_scan_id("delete_score_breakdowns_by_scan", scan_id)
