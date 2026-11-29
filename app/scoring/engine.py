"""Pure, deterministic, coverage-aware trust scoring engine (Phase 5)."""

from app.schemas.common import FindingType, ScannerModuleStatus, Severity
from app.schemas.scan import SeveritySummary
from app.schemas.scanner import OrchestrationResult
from app.schemas.scoring import (
    CategoryScoreBreakdown,
    RiskLevel,
    ScoreAvailability,
    ScoringPolicy,
    ScoringResult,
)
from app.scoring.policy import default_scoring_policy

_RISK_LABELS: dict[RiskLevel, str] = {
    RiskLevel.LOW_DETECTED_RISK: "Low detected risk",
    RiskLevel.ELEVATED_DETECTED_RISK: "Elevated detected risk",
    RiskLevel.MODERATE_DETECTED_RISK: "Moderate detected risk",
    RiskLevel.HIGH_DETECTED_RISK: "High detected risk",
    RiskLevel.CRITICAL_DETECTED_RISK: "Critical detected risk",
    RiskLevel.UNAVAILABLE: "Unavailable",
}


class TrustScoringEngine:
    """Pure, deterministic scoring engine free from network, DB, filesystem, and LLM I/O."""

    def __init__(self, policy: ScoringPolicy | None = None) -> None:
        self._policy = policy or default_scoring_policy()

    @property
    def policy(self) -> ScoringPolicy:
        """Return the immutable validated scoring policy bound to this engine."""
        return self._policy

    def score(self, orchestration_result: OrchestrationResult) -> ScoringResult:
        """Compute deterministic trust score, breakdowns, availability, and risk summary."""
        findings = orchestration_result.aggregation.findings
        coverage = orchestration_result.coverage
        aggregation = orchestration_result.aggregation

        grouped_weights: dict[FindingType, int] = {ft: 0 for ft in FindingType}
        grouped_counts: dict[FindingType, int] = {ft: 0 for ft in FindingType}
        severity_counts: dict[str, int] = {sev.value: 0 for sev in Severity}

        for finding in findings:
            grouped_counts[finding.type] += 1
            grouped_weights[finding.type] += self._policy.severity_weights.weight_for(
                finding.severity
            )
            severity_counts[finding.severity.value] += 1

        breakdowns: list[CategoryScoreBreakdown] = []
        raw_total_penalty = 0
        total_effective_penalty = 0

        for category in FindingType:
            raw_penalty = grouped_weights[category]
            cap = self._policy.category_caps.cap_for(category)
            effective_penalty = min(raw_penalty, cap)
            cap_applied = raw_penalty > cap

            raw_total_penalty += raw_penalty
            total_effective_penalty += effective_penalty

            breakdowns.append(
                CategoryScoreBreakdown(
                    category=category,
                    finding_count=grouped_counts[category],
                    raw_penalty=raw_penalty,
                    penalty_cap=cap,
                    effective_penalty=effective_penalty,
                    cap_applied=cap_applied,
                )
            )

        total_findings = len(findings)
        critical_count = severity_counts[Severity.CRITICAL.value]
        has_critical = critical_count > 0
        severity_summary = SeveritySummary(**severity_counts)

        warnings: list[str] = list(orchestration_result.warnings)
        warnings.extend(coverage.warnings)
        warnings.extend(aggregation.warnings)

        if self._policy.is_custom_policy and self._policy.scoring_version == "vibeguard-v1.0":
            warnings.append(
                f"Custom scoring policy parameters active (fingerprint={self._policy.policy_fingerprint[:12]})."
            )

        if coverage.scanner_results:
            has_usable_analysis = any(
                res.status == ScannerModuleStatus.COMPLETED and res.usable_analysis
                for res in coverage.scanner_results
            )
        else:
            has_usable_analysis = coverage.successful_scanners > 0

        structurally_complete = (
            coverage.total_expected_scanners > 0
            and coverage.successful_scanners >= coverage.total_expected_scanners
            and coverage.unavailable_scanners == 0
            and coverage.skipped_scanners == 0
            and coverage.failed_scanners == 0
            and coverage.timed_out_scanners == 0
            and aggregation.total_rejected_findings == 0
            and aggregation.truncated_findings == 0
            and not any(
                res.truncated
                or res.rejected_finding_count > 0
                or res.incomplete_checks > 0
                or (
                    res.status == ScannerModuleStatus.COMPLETED
                    and not res.usable_analysis
                )
                for res in coverage.scanner_results
            )
        )
        flags_consistent = (
            coverage.is_complete != orchestration_result.should_mark_partial
            and (coverage.is_complete and not orchestration_result.should_mark_partial)
            == (has_usable_analysis and structurally_complete)
        )

        if not flags_consistent:
            warnings.append(
                "Inconsistent scanner coverage metadata detected; official complete score withheld."
            )

        is_truly_complete = (
            has_usable_analysis
            and structurally_complete
            and coverage.is_complete
            and not orchestration_result.should_mark_partial
            and flags_consistent
        )

        if not has_usable_analysis:
            score_availability = ScoreAvailability.UNAVAILABLE
            trust_score: int | None = None
            provisional_score: int | None = None
            points_deducted = 0
            risk_level = RiskLevel.UNAVAILABLE
            warnings.append(
                "Score unavailable: zero scanners completed usable analysis; "
                "a default score of 100 is never assigned without scanner coverage."
            )
            risk_summary = (
                "Score unavailable: no scanners completed usable analysis. "
                "Repository security posture cannot be scored without completed scanner coverage."
            )
        else:
            computed_score = max(0, min(100, 100 - total_effective_penalty))
            points_deducted = 100 - computed_score
            risk_level = self._policy.classify_risk(computed_score)
            label = _RISK_LABELS[risk_level]

            if is_truly_complete:
                score_availability = ScoreAvailability.COMPLETE
                trust_score = computed_score
                provisional_score = None
                if total_findings == 0:
                    risk_summary = (
                        f"{label} ({computed_score}/100): zero vulnerabilities detected within "
                        "implemented scanner coverage. A score of 100 does not guarantee the "
                        "repository is completely secure."
                    )
                else:
                    risk_summary = (
                        f"{label} ({computed_score}/100): {total_findings} validated finding(s) "
                        f"across complete scanner coverage (effective penalty {total_effective_penalty}, "
                        f"points deducted {points_deducted})."
                    )
            else:
                score_availability = ScoreAvailability.PROVISIONAL
                trust_score = None
                provisional_score = computed_score
                warnings.append(
                    "Provisional score only: scanner coverage is incomplete; official trust_score "
                    "is null and this score must not be treated as a definitive security assessment."
                )
                if total_findings == 0:
                    risk_summary = (
                        f"Provisional assessment only — {label} ({computed_score}/100): zero findings "
                        "detected across partial scanner coverage. Incomplete coverage means "
                        "unscanned areas may still contain vulnerabilities."
                    )
                else:
                    risk_summary = (
                        f"Provisional assessment only — {label} ({computed_score}/100): "
                        f"{total_findings} validated finding(s) observed under incomplete scanner "
                        "coverage; official trust_score remains null."
                    )

        if has_critical:
            warnings.append(
                f"Critical vulnerability warning: {critical_count} critical finding(s) detected. "
                "Repository requires immediate remediation and must never be treated as safe."
            )
            risk_summary = (
                f"{risk_summary} CRITICAL WARNING: {critical_count} critical vulnerability "
                "finding(s) detected; repository must not be treated as safe."
            )

        deduped_warnings = list(dict.fromkeys(warnings))

        return ScoringResult(
            trust_score=trust_score,
            provisional_score=provisional_score,
            scoring_version=self._policy.scoring_version,
            policy_fingerprint=self._policy.policy_fingerprint,
            is_custom_policy=self._policy.is_custom_policy,
            total_findings=total_findings,
            critical_finding_count=critical_count,
            has_critical_findings=has_critical,
            severity_summary=severity_summary,
            category_breakdowns=breakdowns,
            raw_total_penalty=raw_total_penalty,
            total_effective_penalty=total_effective_penalty,
            points_deducted=points_deducted,
            scanner_coverage=coverage,
            coverage_complete=is_truly_complete,
            score_availability=score_availability,
            risk_level=risk_level,
            risk_summary=risk_summary,
            contains_mock_results=orchestration_result.contains_mock_results,
            execution_provenance=orchestration_result.execution_provenance,
            warnings=deduped_warnings,
        )
