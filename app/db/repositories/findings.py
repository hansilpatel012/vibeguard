"""CRUD repository for the public.findings table."""

from collections.abc import Sequence
from uuid import UUID

from app.db.client import execute_db_query
from app.db.models import FindingCreateRecord, FindingRecord, FindingUpdateRecord
from app.db.repositories.base import BaseRepository


class FindingsRepository(BaseRepository[FindingRecord]):
    """Data access methods for public.findings."""

    table_name = "findings"
    record_model = FindingRecord

    def create(self, payload: FindingCreateRecord) -> FindingRecord:
        """Insert a single redacted finding."""
        return self._insert_one("create_finding", payload)

    def create_many(self, payloads: Sequence[FindingCreateRecord]) -> list[FindingRecord]:
        """Bulk insert redacted findings for a scan."""
        if not payloads:
            return []
        records = [item.model_dump(mode="json") for item in payloads]
        rows = execute_db_query(
            "create_findings_bulk",
            lambda: self._client.table(self.table_name).insert(records).execute(),
        )
        return self._to_records(rows)

    def get_by_id(self, finding_id: UUID) -> FindingRecord | None:
        """Fetch a finding by UUID, or return None if not found."""
        return self._get_by_id("get_finding_by_id", finding_id)

    def list_by_scan(self, scan_id: UUID) -> list[FindingRecord]:
        """List all findings belonging to a scan."""
        rows = execute_db_query(
            "list_findings_by_scan",
            lambda: (
                self._client.table(self.table_name)
                .select("*")
                .eq("scan_id", str(scan_id))
                .order("created_at", desc=False)
                .execute()
            ),
        )
        return self._to_records(rows)

    def update(self, finding_id: UUID, payload: FindingUpdateRecord) -> FindingRecord:
        """Update AI explanation / remediation fields on an existing finding."""
        return self._update_by_id("update_finding", finding_id, payload.to_update_dict())

    def delete(self, finding_id: UUID) -> bool:
        """Delete a single finding by UUID."""
        return self._delete_by_id("delete_finding", finding_id)

    def delete_by_scan(self, scan_id: UUID) -> int:
        """Delete all findings belonging to a scan."""
        return self._delete_by_scan_id("delete_findings_by_scan", scan_id)
