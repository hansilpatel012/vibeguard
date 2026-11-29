"""CRUD and owner-scoped queries for the public.scans table."""

from __future__ import annotations

import logging
from uuid import UUID

from postgrest.exceptions import APIError

from app.core.logging import redact_sensitive_text
from app.db.client import execute_db_query
from app.db.exceptions import (
    DatabaseOperationError,
    DuplicateFinalizationError,
    IdempotencyConflictError,
    InvalidPersistencePayloadError,
    RecordNotFoundError,
    ScanOwnershipError,
)
from app.db.models import (
    PendingScanCreationResult,
    ScanCreateRecord,
    ScanRecord,
    ScanUpdateRecord,
)
from app.db.repositories.base import BaseRepository
from app.schemas.common import ScanStatus
from app.schemas.repository import validate_github_repo_url

logger = logging.getLogger(__name__)

_TERMINAL_SCAN_STATUSES: frozenset[ScanStatus] = frozenset(
    {ScanStatus.COMPLETED, ScanStatus.PARTIAL, ScanStatus.FAILED}
)


class ScansRepository(BaseRepository[ScanRecord]):
    """Data access methods for public.scans."""

    table_name = "scans"
    record_model = ScanRecord

    def create(self, payload: ScanCreateRecord) -> ScanRecord:
        """Insert a new scan record."""
        return self._insert_one("create_scan", payload)

    def get_by_id(self, scan_id: UUID) -> ScanRecord | None:
        """Fetch a scan record by UUID, or return None if not found."""
        return self._get_by_id("get_scan_by_id", scan_id)

    def get_by_id_for_owner(self, scan_id: UUID, owner_user_id: UUID) -> ScanRecord | None:
        """Fetch a scan record strictly matching both scan_id and non-null owner_user_id."""
        rows = execute_db_query(
            "get_scan_by_id_for_owner",
            lambda: (
                self._client.table(self.table_name)
                .select("*")
                .eq("id", str(scan_id))
                .eq("owner_user_id", str(owner_user_id))
                .limit(1)
                .execute()
            ),
        )
        if not rows:
            return None
        record = self._to_record(rows[0])
        if record.owner_user_id is None or record.owner_user_id != owner_user_id:
            return None
        return record

    def get_by_idempotency_key(
        self, owner_user_id: UUID, idempotency_key: str
    ) -> ScanRecord | None:
        """Fetch an existing scan matching (owner_user_id, idempotency_key)."""
        cleaned = idempotency_key.strip()
        if not cleaned:
            return None
        rows = execute_db_query(
            "get_scan_by_idempotency_key",
            lambda: (
                self._client.table(self.table_name)
                .select("*")
                .eq("owner_user_id", str(owner_user_id))
                .eq("idempotency_key", cleaned)
                .limit(1)
                .execute()
            ),
        )
        if not rows:
            return None
        record = self._to_record(rows[0])
        if record.owner_user_id != owner_user_id:
            return None
        return record

    def create_pending_for_owner(
        self,
        *,
        owner_user_id: UUID,
        repo_url: str,
        idempotency_key: str | None = None,
        scoring_version: str | None = None,
        repo_full_name: str | None = None,
        default_branch: str | None = None,
    ) -> PendingScanCreationResult:
        """Create a pending owner-scoped scan with owner-scoped idempotency support."""
        validated = validate_github_repo_url(repo_url)
        normalized_url = validated.normalized_url
        resolved_full_name = repo_full_name or validated.full_name
        cleaned_key = idempotency_key.strip() if idempotency_key and idempotency_key.strip() else None

        if cleaned_key is not None:
            existing = self.get_by_idempotency_key(owner_user_id, cleaned_key)
            if existing is not None:
                try:
                    existing_norm = validate_github_repo_url(existing.repo_url).normalized_url
                except ValueError:
                    existing_norm = existing.repo_url.strip()
                if existing_norm != normalized_url:
                    raise IdempotencyConflictError(
                        "Idempotency-Key was already used for a different repository URL."
                    )
                return PendingScanCreationResult(
                    scan=existing,
                    created=False,
                    idempotent_replay=True,
                )

        payload = ScanCreateRecord(
            repo_url=normalized_url,
            status=ScanStatus.PENDING,
            total_findings=0,
            scoring_version=scoring_version,
            owner_user_id=owner_user_id,
            idempotency_key=cleaned_key,
            repo_full_name=resolved_full_name,
            default_branch=default_branch,
            execution_provenance="production",
        )
        data = payload.model_dump(mode="json")

        try:
            response = self._client.table(self.table_name).insert(data).execute()
        except APIError as exc:
            code = str(getattr(exc, "code", "") or "")
            msg = redact_sensitive_text(str(getattr(exc, "message", "") or str(exc)))
            logger.error("Supabase API error during create_pending_for_owner: %s", msg)
            if cleaned_key is not None and (code == "23505" or "uq_scans_owner_idempotency" in msg):
                raced = self.get_by_idempotency_key(owner_user_id, cleaned_key)
                if raced is not None:
                    try:
                        raced_norm = validate_github_repo_url(raced.repo_url).normalized_url
                    except ValueError:
                        raced_norm = raced.repo_url.strip()
                    if raced_norm != normalized_url:
                        raise IdempotencyConflictError(
                            "Idempotency-Key was already used for a different repository URL."
                        ) from exc
                    return PendingScanCreationResult(
                        scan=raced,
                        created=False,
                        idempotent_replay=True,
                    )
            raise DatabaseOperationError("Database operation 'create_pending_for_owner' failed.") from exc
        except Exception as exc:
            logger.error(
                "Unexpected error during create_pending_for_owner: %s",
                redact_sensitive_text(str(exc)),
            )
            raise DatabaseOperationError("Database operation 'create_pending_for_owner' failed.") from exc

        rows = getattr(response, "data", None)
        if isinstance(rows, dict):
            rows = [rows]
        if not isinstance(rows, list) or not rows:
            raise RecordNotFoundError("scans insert returned no record.")

        return PendingScanCreationResult(
            scan=self._to_record(rows[0]),
            created=True,
            idempotent_replay=False,
        )

    def list(self, *, limit: int = 50, offset: int = 0) -> list[ScanRecord]:
        """List scans ordered newest-first."""
        safe_limit = max(1, min(limit, 200))
        safe_offset = max(0, offset)
        rows = execute_db_query(
            "list_scans",
            lambda: (
                self._client.table(self.table_name)
                .select("*")
                .order("created_at", desc=True)
                .range(safe_offset, safe_offset + safe_limit - 1)
                .execute()
            ),
        )
        return self._to_records(rows)

    def list_by_owner(
        self, owner_user_id: UUID, *, limit: int = 20, offset: int = 0
    ) -> list[ScanRecord]:
        """List scans strictly owned by owner_user_id (never returning ownerless legacy scans)."""
        safe_limit = max(1, min(limit, 200))
        safe_offset = max(0, offset)
        rows = execute_db_query(
            "list_scans_by_owner",
            lambda: (
                self._client.table(self.table_name)
                .select("*")
                .eq("owner_user_id", str(owner_user_id))
                .order("created_at", desc=True)
                .order("id", desc=True)
                .range(safe_offset, safe_offset + safe_limit - 1)
                .execute()
            ),
        )
        records = self._to_records(rows)
        return [rec for rec in records if rec.owner_user_id == owner_user_id]

    def update(self, scan_id: UUID, payload: ScanUpdateRecord) -> ScanRecord:
        """Update fields on an existing scan record."""
        return self._update_by_id("update_scan", scan_id, payload.to_update_dict())

    def update_lifecycle_for_owner(
        self, scan_id: UUID, owner_user_id: UUID, payload: ScanUpdateRecord
    ) -> ScanRecord:
        """Safely update non-terminal lifecycle state after verifying ownership."""
        if payload.status in {ScanStatus.COMPLETED, ScanStatus.PARTIAL}:
            raise InvalidPersistencePayloadError(
                "Terminal completed/partial report state must be finalized via persist_final_scan_report."
            )

        existing = self.get_by_id_for_owner(scan_id, owner_user_id)
        if existing is None:
            raw = self.get_by_id(scan_id)
            if raw is not None:
                raise ScanOwnershipError()
            raise RecordNotFoundError(f"Scan {scan_id} was not found.")

        if existing.status in _TERMINAL_SCAN_STATUSES:
            raise DuplicateFinalizationError(
                f"Scan {scan_id} is already finalized with status '{existing.status.value}'."
            )

        updates = payload.to_update_dict()
        if not updates:
            return existing

        rows = execute_db_query(
            "update_scan_lifecycle_for_owner",
            lambda: (
                self._client.table(self.table_name)
                .update(updates)
                .eq("id", str(scan_id))
                .eq("owner_user_id", str(owner_user_id))
                .execute()
            ),
        )
        if not rows:
            raise RecordNotFoundError(f"Scan {scan_id} was not found for caller.")
        record = self._to_record(rows[0])
        if record.owner_user_id != owner_user_id:
            raise ScanOwnershipError()
        return record

    def delete(self, scan_id: UUID) -> bool:
        """Delete a scan record (cascades to findings, score_breakdowns, scan_logs)."""
        return self._delete_by_id("delete_scan", scan_id)
