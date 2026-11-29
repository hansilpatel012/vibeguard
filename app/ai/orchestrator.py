"""AI enrichment orchestrator with priority budgets, short-circuiting, and offline fallback."""

import asyncio
import logging
import threading
import time
from typing import Literal
from uuid import UUID

import httpx

from app.ai.fallback import generate_rule_based_enrichment
from app.ai.gemini_provider import GeminiLLMProvider
from app.ai.prompts import build_local_fix_prompt
from app.ai.provider import (
    AIProviderBlockedOrInvalidError,
    AIProviderConfigOrAuthError,
    AIProviderNetworkError,
    AIProviderRateLimitError,
    DisabledLLMProvider,
    LLMProvider,
)
from app.ai.sanitizer import SanitizedFindingInput, sanitize_finding_for_llm
from app.core.config import Settings, get_settings
from app.core.logging import redact_sensitive_text
from app.db.models import ScanLogCreateRecord, ScanUpdateRecord
from app.db.repositories.scan_logs import ScanLogsRepository
from app.db.repositories.scans import ScansRepository
from app.schemas.ai import (
    AIEnrichmentBatchResult,
    AIEnrichmentCoverage,
    EnrichmentSource,
    EnrichmentStatus,
    FindingEnrichment,
    LLMStructuredResponse,
)
from app.schemas.common import ScanStatus, Severity
from app.schemas.scanner import AggregatedFinding

logger = logging.getLogger(__name__)

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}


class AIEnrichmentOrchestrator:
    """Coordinates bounded, sanitized LLM enrichment with automatic deterministic fallback."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        provider: LLMProvider | None = None,
        scans_repo: ScansRepository | None = None,
        scan_logs_repo: ScanLogsRepository | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._custom_provider = provider
        self._scans_repo = scans_repo
        self._scan_logs_repo = scan_logs_repo
        self._transport = transport

    def _log_stage(
        self,
        scan_id: UUID | None,
        *,
        status: str,
        message: str,
        is_production_provenance: bool,
        update_scan_status: bool = False,
    ) -> None:
        if not is_production_provenance or scan_id is None:
            return
        if update_scan_status and self._scans_repo is not None:
            try:
                self._scans_repo.update(scan_id, ScanUpdateRecord(status=ScanStatus.ANALYZING))
            except Exception as exc:
                logger.warning(
                    "Failed updating scan %s to analyzing: %s",
                    scan_id,
                    redact_sensitive_text(str(exc)),
                )
        if self._scan_logs_repo is not None:
            try:
                self._scan_logs_repo.create(
                    ScanLogCreateRecord(
                        scan_id=scan_id,
                        stage="analyzing",
                        status=status,
                        sanitized_message=redact_sensitive_text(message),
                    )
                )
            except Exception as exc:
                logger.warning(
                    "Failed writing analyzing log for %s: %s",
                    scan_id,
                    redact_sensitive_text(str(exc)),
                )

    async def enrich_findings(
        self,
        findings: list[AggregatedFinding],
        *,
        allow_external_enrichment: bool | None = None,
        execution_provenance: Literal["production", "test_mock", "test_synthetic"] = "production",
        scan_id: UUID | None = None,
    ) -> AIEnrichmentBatchResult:
        """Enrich aggregated scanner findings cleanly without mutating detection results or scores."""
        started = time.monotonic()
        deadline = started + float(self._settings.ai_total_deadline_seconds)
        is_prod_provenance = execution_provenance == "production"

        self._log_stage(
            scan_id,
            status="started",
            message=f"Starting AI enrichment for {len(findings)} aggregated finding(s).",
            is_production_provenance=is_prod_provenance,
            update_scan_status=True,
        )

        owns_provider = False
        if self._custom_provider is not None:
            provider: LLMProvider = self._custom_provider
        elif self._settings.llm_provider == "gemini":
            provider = GeminiLLMProvider(
                self._settings,
                deadline_monotonic=deadline,
                transport=self._transport,
            )
            owns_provider = True
        else:
            provider = DisabledLLMProvider()

        consent_granted = bool(
            allow_external_enrichment
            if allow_external_enrichment is not None
            else self._settings.ai_allow_external_enrichment
        )

        warnings: list[str] = []
        llm_active = provider.is_enabled

        if not provider.is_enabled:
            warnings.append(
                "External LLM provider is disabled; using deterministic offline rule-based enrichment."
            )
            llm_active = False
        elif not consent_granted:
            warnings.append(
                "External AI data transmission is not authorized for this scan; using offline rule-based fallback."
            )
            llm_active = False
        elif not is_prod_provenance and not provider.uses_mock_transport and not self._settings.run_llm_live_tests:
            warnings.append(
                f"Blocked live external LLM call for '{execution_provenance}' execution provenance; using offline fallback."
            )
            llm_active = False

        indexed_keys = [f"finding-{idx + 1:04d}" for idx in range(len(findings))]
        if not findings:
            if owns_provider:
                await provider.aclose()
            return AIEnrichmentBatchResult(
                enrichments=[],
                coverage=AIEnrichmentCoverage(
                    provider_name=provider.provider_name if llm_active else "rule_based_fallback",
                    model_name=provider.model_name if llm_active else None,
                    llm_enabled=llm_active,
                    external_consent_granted=consent_granted,
                    total_findings=0,
                    llm_eligible_findings=0,
                    enriched_via_llm=0,
                    enriched_via_fallback=0,
                    unavailable_count=0,
                    skipped_budget_count=0,
                    cache_hits=0,
                    requests_attempted=0,
                    duration_seconds=round(max(0.0, time.monotonic() - started), 4),
                    warnings=warnings,
                ),
                warnings=warnings,
            )

        # Prioritize Critical -> High -> Medium -> Low for LLM eligibility cap
        prioritized_indices = sorted(
            range(len(findings)),
            key=lambda i: (_SEVERITY_ORDER[findings[i].severity], i),
        )
        llm_cap = self._settings.ai_max_findings_per_scan if llm_active else 0
        llm_target_indices = prioritized_indices[:llm_cap]
        overflow_indices = prioritized_indices[llm_cap:]

        results_by_idx: dict[int, FindingEnrichment] = {}
        enriched_via_llm = 0
        enriched_via_fallback = 0
        skipped_budget_count = len(overflow_indices) if llm_active else 0
        cache_hits = 0
        requests_attempted = 0
        short_circuited = False
        cancelled_or_timed_out = False

        if skipped_budget_count > 0:
            warnings.append(
                f"AI LLM budget cap ({llm_cap}) reached; {skipped_budget_count} lower-priority "
                "finding(s) enriched via deterministic rule-based fallback."
            )

        for idx in overflow_indices:
            results_by_idx[idx] = generate_rule_based_enrichment(
                findings[idx],
                finding_key=indexed_keys[idx],
                status=EnrichmentStatus.FALLBACK,
            )
            enriched_via_fallback += 1

        if llm_active and llm_target_indices:
            semaphore = asyncio.Semaphore(self._settings.ai_max_concurrent_requests)
            cache: dict[tuple[str, str, str, str], LLMStructuredResponse] = {}
            cancel_event = threading.Event()
            consecutive_failures = 0

            try:
                async with asyncio.timeout(max(0.1, deadline - time.monotonic())):
                    for idx in llm_target_indices:
                        finding = findings[idx]
                        fkey = indexed_keys[idx]

                        if short_circuited or cancel_event.is_set():
                            results_by_idx[idx] = generate_rule_based_enrichment(
                                finding,
                                finding_key=fkey,
                                status=EnrichmentStatus.FALLBACK,
                            )
                            enriched_via_fallback += 1
                            continue

                        sanitized = sanitize_finding_for_llm(
                            finding,
                            max_input_chars=self._settings.ai_max_input_chars,
                        )
                        cached_llm = cache.get(sanitized.cache_signature)
                        if cached_llm is not None:
                            cache_hits += 1
                            results_by_idx[idx] = _attach_local_prompt(
                                finding,
                                finding_key=fkey,
                                llm_resp=cached_llm,
                            )
                            enriched_via_llm += 1
                            continue

                        async with semaphore:
                            remaining = deadline - time.monotonic()
                            if remaining <= 0.05:
                                cancelled_or_timed_out = True
                                short_circuited = True
                                warnings.append("AI enrichment deadline reached; falling back for remaining findings.")
                                results_by_idx[idx] = generate_rule_based_enrichment(
                                    finding, finding_key=fkey, status=EnrichmentStatus.FALLBACK
                                )
                                enriched_via_fallback += 1
                                continue

                            requests_attempted += 1
                            try:
                                llm_resp = await provider.enrich_finding(
                                    sanitized,
                                    timeout_seconds=min(float(self._settings.llm_timeout_seconds), remaining),
                                    cancel_event=cancel_event,
                                )
                                consecutive_failures = 0
                                cache[sanitized.cache_signature] = llm_resp
                                results_by_idx[idx] = _attach_local_prompt(
                                    finding,
                                    finding_key=fkey,
                                    llm_resp=llm_resp,
                                )
                                enriched_via_llm += 1
                            except AIProviderConfigOrAuthError as exc:
                                short_circuited = True
                                warnings.append(
                                    f"External LLM configuration/auth/model unavailable ({redact_sensitive_text(str(exc))}); "
                                    "short-circuiting to rule-based fallback."
                                )
                                results_by_idx[idx] = generate_rule_based_enrichment(
                                    finding, finding_key=fkey, status=EnrichmentStatus.FALLBACK
                                )
                                enriched_via_fallback += 1
                            except (AIProviderRateLimitError, AIProviderNetworkError, AIProviderBlockedOrInvalidError) as exc:
                                consecutive_failures += 1
                                warnings.append(redact_sensitive_text(str(exc)))
                                if consecutive_failures >= 2 or isinstance(exc, AIProviderRateLimitError):
                                    short_circuited = True
                                    warnings.append(
                                        "Short-circuiting remaining external LLM calls after provider failure/rate limit; "
                                        "using rule-based fallback."
                                    )
                                results_by_idx[idx] = generate_rule_based_enrichment(
                                    finding, finding_key=fkey, status=EnrichmentStatus.FALLBACK
                                )
                                enriched_via_fallback += 1
            except TimeoutError:
                cancel_event.set()
                cancelled_or_timed_out = True
                warnings.append("AI enrichment exceeded total deadline; preserving completed items and falling back.")
            except asyncio.CancelledError:
                cancel_event.set()
                cancelled_or_timed_out = True
                warnings.append("AI enrichment was cancelled; preserving completed items and falling back.")
                if owns_provider:
                    await provider.aclose()
                # Preserve partial validated items + fill remaining deterministically before propagating/returning?
                # Re-raising CancelledError on task cancellation if caller cancelled; here fill fallback only on timeout
                raise
            finally:
                if owns_provider:
                    await provider.aclose()
        elif owns_provider:
            await provider.aclose()

        # Ensure every single finding has an enrichment entry in original finding order
        for idx, finding in enumerate(findings):
            if idx not in results_by_idx:
                results_by_idx[idx] = generate_rule_based_enrichment(
                    finding,
                    finding_key=indexed_keys[idx],
                    status=EnrichmentStatus.FALLBACK,
                )
                enriched_via_fallback += 1

        ordered_enrichments = [results_by_idx[i] for i in range(len(findings))]
        deduped_warnings = list(dict.fromkeys(warnings))
        duration = round(max(0.0, time.monotonic() - started), 4)

        coverage = AIEnrichmentCoverage(
            provider_name=provider.provider_name if llm_active else "rule_based_fallback",
            model_name=provider.model_name if llm_active else None,
            llm_enabled=llm_active,
            external_consent_granted=consent_granted,
            total_findings=len(findings),
            llm_eligible_findings=len(llm_target_indices),
            enriched_via_llm=enriched_via_llm,
            enriched_via_fallback=enriched_via_fallback,
            unavailable_count=0,
            skipped_budget_count=skipped_budget_count,
            cache_hits=cache_hits,
            requests_attempted=requests_attempted,
            short_circuited=short_circuited,
            cancelled_or_timed_out=cancelled_or_timed_out,
            duration_seconds=duration,
            warnings=deduped_warnings,
        )

        self._log_stage(
            scan_id,
            status="completed" if enriched_via_llm > 0 or not llm_active else "fallback",
            message=(
                f"AI enrichment finished: llm={enriched_via_llm}, fallback={enriched_via_fallback}, "
                f"short_circuited={short_circuited}."
            ),
            is_production_provenance=is_prod_provenance,
            update_scan_status=False,
        )

        return AIEnrichmentBatchResult(
            enrichments=ordered_enrichments,
            coverage=coverage,
            warnings=deduped_warnings,
        )


def _attach_local_prompt(
    finding: AggregatedFinding,
    *,
    finding_key: str,
    llm_resp: LLMStructuredResponse,
) -> FindingEnrichment:
    """Bind validated LLM fields to immutable local finding metadata and trusted fix prompt."""
    fix_prompt = build_local_fix_prompt(
        finding,
        recommended_fix=llm_resp.recommended_fix,
        verification_steps=llm_resp.verification_steps,
    )
    return FindingEnrichment(
        finding_key=finding_key,
        finding_type=finding.type,
        severity=finding.severity,
        file=finding.file,
        line=finding.line,
        title=finding.title,
        redacted_evidence=finding.redacted_evidence,
        explanation=llm_resp.explanation,
        potential_impact=llm_resp.potential_impact,
        recommended_fix=llm_resp.recommended_fix,
        verification_steps=llm_resp.verification_steps,
        confidence_note=llm_resp.confidence_note,
        fix_prompt=fix_prompt,
        enrichment_source=EnrichmentSource.LLM,
        enrichment_status=EnrichmentStatus.COMPLETED,
        warnings=[],
    )
