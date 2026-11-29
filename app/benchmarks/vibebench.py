"""Independent synthetic VibeBench dataset loader, matching rules, and metric evaluator.

Note: Member 5's submitted handoff directory did not contain a VibeBench dataset.
This module implements an independently authored synthetic benchmark suite under
``tests/fixtures/vibebench/`` and must never be conflated with Member 5's work or
used to claim universal detection accuracy.
"""

import json
from pathlib import Path
from typing import Any, Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field

from app.core.config import Settings
from app.schemas.ai import CompleteScanReport
from app.schemas.common import FindingType
from app.services.scan_pipeline import execute_internal_scan_pipeline
from tests.test_member2_integration import _build_zip, _github_transport

BENCHMARK_NOTICE = (
    "Independent synthetic VibeBench suite constructed by Member 3 because Member 5's "
    "repository contribution did not supply the original VibeBench dataset."
)


class BenchmarkExpectedFinding(BaseModel):
    """Independent ground-truth expectation keyed by file, line, and FindingType."""

    model_config = ConfigDict(extra="forbid")

    file: str = Field(..., min_length=1)
    line: int = Field(..., ge=0)
    finding_type: FindingType
    split: Literal["dev", "held_out"] = "dev"
    expected_miss_limitation: bool = False
    note: str = ""


class CategoryBenchmarkMetrics(BaseModel):
    """Per-category precision, recall, F1, TP/FP/FN counts."""

    category: str
    expected_total: int
    expected_in_scope: int
    expected_known_limitations: int
    true_positives: int
    false_positives: int
    false_negatives_in_scope: int
    false_negatives_limitations: int
    precision: float
    recall_in_scope: float
    recall_overall: float
    f1_in_scope: float


class VibeBenchReport(BaseModel):
    """Complete synthetic benchmark measurement report with explicit methodology limits."""

    dataset_name: str
    notice: str
    total_files: int
    dev_file_count: int
    held_out_file_count: int
    negative_control_files: list[str]
    expected_total_findings: int
    expected_in_scope_findings: int
    expected_limitation_misses: int
    actual_total_findings: int
    true_positives: int
    false_positives: int
    false_negatives_in_scope: int
    false_negatives_including_limitations: int
    precision: float
    recall_in_scope: float
    recall_overall: float
    f1_in_scope: float
    ai_enrichments_completed_or_fallback: int
    per_category: list[CategoryBenchmarkMetrics]
    matched_incomplete_cases: list[str]
    coverage_limitations: list[str]
    execution_provenance: str
    workspace_cleaned: bool


def load_vibebench_suite(
    fixture_dir: Path | None = None,
) -> dict[str, Any]:
    """Load synthetic VibeBench manifests, source fixtures, and independent ground-truth labels."""
    base = fixture_dir or (Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "vibebench")
    spec = json.loads((base / "suite.json").read_text(encoding="utf-8"))
    files: dict[str, bytes] = {}
    for entry in spec["files"]:
        rel = entry["path"]
        raw = (base / entry["source"]).read_bytes()
        files[rel] = raw
    return {
        "dataset_name": spec["dataset_name"],
        "files": files,
        "file_metadata": spec["files"],
        "expected_findings": [BenchmarkExpectedFinding.model_validate(item) for item in spec["expected_findings"]],
        "negative_control_files": list(spec["negative_control_files"]),
        "limitations": list(spec["coverage_limitations"]),
    }


def _vibebench_pkg_mock_transport() -> httpx.MockTransport:
    """Deterministic offline PyPI/OSV mock matching VibeBench synthetic package cases cleanly."""
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://pypi.org/pypi/requests/2.31.0/json":
            return httpx.Response(200, json={"info": {"summary": "HTTP library"}, "releases": {"2.31.0": [{}]}})
        if url == "https://pypi.org/pypi/fastapi/0.115.0/json":
            return httpx.Response(200, json={"info": {"summary": "FastAPI"}, "releases": {"0.115.0": [{}]}})
        if url.startswith("https://pypi.org/pypi/"):
            return httpx.Response(404)
        if url == "https://api.osv.dev/v1/querybatch":
            payload = json.loads(request.content.decode("utf-8"))
            results = []
            for q in payload.get("queries", []):
                pkg_name = q.get("package", {}).get("name")
                ver = q.get("version")
                if pkg_name == "requests" and ver == "2.31.0":
                    results.append({"vulns": [{"id": "GHSA-9wx4-h78v-vm56"}]})
                else:
                    results.append({"vulns": []})
            return httpx.Response(200, json={"results": results})
        if url == "https://api.osv.dev/v1/vulns/GHSA-9wx4-h78v-vm56":
            return httpx.Response(
                200,
                json={
                    "id": "GHSA-9wx4-h78v-vm56",
                    "aliases": ["CVE-2024-35195"],
                    "database_specific": {"severity": "MEDIUM"},
                    "summary": "Requests Session verify=False reuse bug",
                    "affected": [
                        {
                            "package": {"ecosystem": "PyPI", "name": "requests"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.32.0"}]}],
                        }
                    ],
                },
            )
        return httpx.Response(404)

    return httpx.MockTransport(handler)


async def run_synthetic_vibebench(
    *,
    fixture_dir: Path | None = None,
    split: Literal["all", "dev", "held_out"] = "all",
    settings: Settings | None = None,
) -> VibeBenchReport:
    """Execute full offline VibeGuard pipeline over the labeled synthetic VibeBench dataset."""
    suite = load_vibebench_suite(fixture_dir)
    selected_meta = [
        item
        for item in suite["file_metadata"]
        if split == "all" or item.get("split", "dev") == split
    ]
    selected_paths = {item["path"] for item in selected_meta}
    files_bytes = {k: v for k, v in suite["files"].items() if k in selected_paths}
    expected = [
        item
        for item in suite["expected_findings"]
        if item.file in selected_paths
    ]
    neg_controls = [p for p in suite["negative_control_files"] if p in selected_paths]

    sha = "f" * 40
    zip_bytes = _build_zip(sha, files_bytes)
    active_settings = settings or Settings(_env_file=None, llm_provider="disabled")

    report: CompleteScanReport = await execute_internal_scan_pipeline(
        "https://github.com/octocat/demo",
        settings=active_settings,
        github_transport=_github_transport(sha, zip_bytes),
        package_transport=_vibebench_pkg_mock_transport(),
    )

    actual_keys: set[tuple[str, int, str]] = {
        (f.file, f.line, f.type.value)
        for f in report.scoring_result.scanner_coverage.scanner_results
        if False  # placeholder to preserve type inference
    }
    # Match strictly on (file, line, finding_type)
    actual_list = list(
        dict.fromkeys(
            (e.file, e.line, e.finding_type.value) for e in report.ai_result.enrichments
        )
    )
    actual_keys = set(actual_list)

    expected_keys_in_scope = {
        (e.file, e.line, e.finding_type.value)
        for e in expected
        if not e.expected_miss_limitation
    }
    expected_keys_all = {(e.file, e.line, e.finding_type.value) for e in expected}
    expected_keys_limit = {
        (e.file, e.line, e.finding_type.value)
        for e in expected
        if e.expected_miss_limitation
    }

    matched_tp = actual_keys & expected_keys_all
    fp_keys = actual_keys - expected_keys_all
    fn_in_scope = expected_keys_in_scope - actual_keys
    fn_all = expected_keys_all - actual_keys

    per_category: list[CategoryBenchmarkMetrics] = []
    for ft in FindingType:
        cat_exp_all = {k for k in expected_keys_all if k[2] == ft.value}
        cat_exp_scope = {k for k in expected_keys_in_scope if k[2] == ft.value}
        cat_exp_limit = {k for k in expected_keys_limit if k[2] == ft.value}
        cat_actual = {k for k in actual_keys if k[2] == ft.value}

        tp = len(cat_actual & cat_exp_all)
        fp = len(cat_actual - cat_exp_all)
        fn_s = len(cat_exp_scope - cat_actual)
        fn_l = len(cat_exp_limit - cat_actual)

        prec = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 1.0
        rec_scope = round(tp / len(cat_exp_scope), 4) if len(cat_exp_scope) > 0 else 1.0
        rec_all = round(tp / len(cat_exp_all), 4) if len(cat_exp_all) > 0 else 1.0
        f1 = round((2 * prec * rec_scope) / (prec + rec_scope), 4) if (prec + rec_scope) > 0 else 0.0

        per_category.append(
            CategoryBenchmarkMetrics(
                category=ft.value,
                expected_total=len(cat_exp_all),
                expected_in_scope=len(cat_exp_scope),
                expected_known_limitations=len(cat_exp_limit),
                true_positives=tp,
                false_positives=fp,
                false_negatives_in_scope=fn_s,
                false_negatives_limitations=fn_l,
                precision=prec,
                recall_in_scope=rec_scope,
                recall_overall=rec_all,
                f1_in_scope=f1,
            )
        )

    tp_total = len(matched_tp)
    fp_total = len(fp_keys)
    fn_scope_total = len(fn_in_scope)
    fn_all_total = len(fn_all)

    precision = round(tp_total / (tp_total + fp_total), 4) if (tp_total + fp_total) > 0 else 1.0
    recall_scope = (
        round(tp_total / len(expected_keys_in_scope), 4) if expected_keys_in_scope else 1.0
    )
    recall_all = round(tp_total / len(expected_keys_all), 4) if expected_keys_all else 1.0
    f1_scope = (
        round((2 * precision * recall_scope) / (precision + recall_scope), 4)
        if (precision + recall_scope) > 0
        else 0.0
    )

    incomplete_warnings = [
        f"{r.scanner_id}: incomplete_checks={r.incomplete_checks}, usable={r.usable_analysis}"
        for r in report.scoring_result.scanner_coverage.scanner_results
        if r.incomplete_checks > 0 or not r.usable_analysis
    ]

    return VibeBenchReport(
        dataset_name=suite["dataset_name"],
        notice=BENCHMARK_NOTICE,
        total_files=len(selected_meta),
        dev_file_count=sum(1 for i in selected_meta if i.get("split", "dev") == "dev"),
        held_out_file_count=sum(1 for i in selected_meta if i.get("split") == "held_out"),
        negative_control_files=neg_controls,
        expected_total_findings=len(expected_keys_all),
        expected_in_scope_findings=len(expected_keys_in_scope),
        expected_limitation_misses=len(expected_keys_limit),
        actual_total_findings=len(actual_keys),
        true_positives=tp_total,
        false_positives=fp_total,
        false_negatives_in_scope=fn_scope_total,
        false_negatives_including_limitations=fn_all_total,
        precision=precision,
        recall_in_scope=recall_scope,
        recall_overall=recall_all,
        f1_in_scope=f1_scope,
        ai_enrichments_completed_or_fallback=len(report.ai_result.enrichments),
        per_category=per_category,
        matched_incomplete_cases=incomplete_warnings,
        coverage_limitations=suite["limitations"],
        execution_provenance=report.execution_provenance,
        workspace_cleaned=report.workspace_cleaned,
    )
