"""Shared base repository helpers for Supabase table CRUD operations."""

from typing import Any, Generic, TypeVar
from uuid import UUID

from pydantic import BaseModel
from supabase import Client

from app.db.client import execute_db_query
from app.db.exceptions import RecordNotFoundError

RecordT = TypeVar("RecordT", bound=BaseModel)


class BaseRepository(Generic[RecordT]):
    """Generic CRUD helpers parameterized by Supabase table name and record model."""

    table_name: str
    record_model: type[RecordT]

    def __init__(self, client: Client) -> None:
        self._client = client

    def _to_record(self, row: dict[str, Any]) -> RecordT:
        return self.record_model.model_validate(row)

    def _to_records(self, rows: list[dict[str, Any]]) -> list[RecordT]:
        return [self._to_record(row) for row in rows]

    def _insert_one(self, operation: str, payload: BaseModel) -> RecordT:
        data = payload.model_dump(mode="json")
        rows = execute_db_query(
            operation,
            lambda: self._client.table(self.table_name).insert(data).execute(),
        )
        if not rows:
            raise RecordNotFoundError(f"{self.table_name} insert returned no record.")
        return self._to_record(rows[0])

    def _get_by_id(self, operation: str, record_id: UUID) -> RecordT | None:
        rows = execute_db_query(
            operation,
            lambda: (
                self._client.table(self.table_name)
                .select("*")
                .eq("id", str(record_id))
                .limit(1)
                .execute()
            ),
        )
        return self._to_record(rows[0]) if rows else None

    def _update_by_id(
        self, operation: str, record_id: UUID, updates: dict[str, Any]
    ) -> RecordT:
        if not updates:
            existing = self._get_by_id(f"{operation}_lookup", record_id)
            if existing is None:
                raise RecordNotFoundError(f"Record {record_id} not found in {self.table_name}.")
            return existing

        rows = execute_db_query(
            operation,
            lambda: (
                self._client.table(self.table_name)
                .update(updates)
                .eq("id", str(record_id))
                .execute()
            ),
        )
        if not rows:
            raise RecordNotFoundError(f"Record {record_id} not found in {self.table_name}.")
        return self._to_record(rows[0])

    def _delete_by_id(self, operation: str, record_id: UUID) -> bool:
        rows = execute_db_query(
            operation,
            lambda: (
                self._client.table(self.table_name)
                .delete()
                .eq("id", str(record_id))
                .execute()
            ),
        )
        return len(rows) > 0

    def _delete_by_scan_id(self, operation: str, scan_id: UUID) -> int:
        rows = execute_db_query(
            operation,
            lambda: (
                self._client.table(self.table_name)
                .delete()
                .eq("scan_id", str(scan_id))
                .execute()
            ),
        )
        return len(rows)
