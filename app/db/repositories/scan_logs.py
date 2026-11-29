"""CRUD repository for the public.scan_logs table."""

from uuid import UUID

from app.db.client import execute_db_query
from app.db.models import ScanLogCreateRecord, ScanLogRecord, ScanLogUpdateRecord
from app.db.repositories.base import BaseRepository


class ScanLogsRepository(BaseRepository[ScanLogRecord]):
    """Data access methods for public.scan_logs."""

    table_name = "scan_logs"
    record_model = ScanLogRecord

    def create(self, payload: ScanLogCreateRecord) -> ScanLogRecord:
        """Insert a sanitized scan progress log entry."""
        return self._insert_one("create_scan_log", payload)

    def get_by_id(self, log_id: UUID) -> ScanLogRecord | None:
        """Fetch a scan log entry by UUID, or return None if not found."""
        return self._get_by_id("get_scan_log_by_id", log_id)

    def list_by_scan(self, scan_id: UUID) -> list[ScanLogRecord]:
        """List chronological sanitized logs for a scan."""
        rows = execute_db_query(
            "list_scan_logs_by_scan",
            lambda: (
                self._client.table(self.table_name)
                .select("*")
                .eq("scan_id", str(scan_id))
                .order("timestamp", desc=False)
                .execute()
            ),
        )
        return self._to_records(rows)

    def update(self, log_id: UUID, payload: ScanLogUpdateRecord) -> ScanLogRecord:
        """Update status or sanitized message on an existing scan log."""
        return self._update_by_id("update_scan_log", log_id, payload.to_update_dict())

    def delete(self, log_id: UUID) -> bool:
        """Delete a single scan log entry by UUID."""
        return self._delete_by_id("delete_scan_log", log_id)

    def delete_by_scan(self, scan_id: UUID) -> int:
        """Delete all scan logs for a scan."""
        return self._delete_by_scan_id("delete_scan_logs_by_scan", scan_id)
