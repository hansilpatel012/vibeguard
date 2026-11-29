"""Canonicalized PyPI typosquatting detection with metadata corroboration."""

from dataclasses import dataclass

from packaging.utils import canonicalize_name
from rapidfuzz import fuzz, process

from app.schemas.common import FindingType, Severity
from app.schemas.finding import ScannerFinding
from app.scanners.package.models import ParsedDependency, PyPIVerificationResult, RegistryCheckStatus

POPULAR_PYPI_PACKAGES: tuple[str, ...] = tuple(
    sorted(
        {
            canonicalize_name(name)
            for name in (
                "aiohttp",
                "alembic",
                "anthropic",
                "beautifulsoup4",
                "black",
                "boto3",
                "botocore",
                "celery",
                "certifi",
                "charset-normalizer",
                "click",
                "cryptography",
                "django",
                "duckdb",
                "fastapi",
                "flask",
                "gradio",
                "gunicorn",
                "httpx",
                "huggingface-hub",
                "idna",
                "jinja2",
                "langchain",
                "lxml",
                "marshmallow",
                "matplotlib",
                "mypy",
                "numpy",
                "openai",
                "openpyxl",
                "orjson",
                "packaging",
                "pandas",
                "paramiko",
                "passlib",
                "pillow",
                "pip",
                "plotly",
                "polars",
                "psycopg2",
                "psycopg2-binary",
                "pyarrow",
                "pydantic",
                "pydantic-settings",
                "pyjwt",
                "pymongo",
                "pytest",
                "python-dateutil",
                "python-dotenv",
                "pytz",
                "pyyaml",
                "redis",
                "regex",
                "requests",
                "rich",
                "ruff",
                "scikit-learn",
                "scipy",
                "seaborn",
                "selenium",
                "setuptools",
                "six",
                "sqlalchemy",
                "starlette",
                "statsmodels",
                "streamlit",
                "tensorflow",
                "torch",
                "torchvision",
                "tqdm",
                "transformers",
                "twine",
                "typer",
                "typing-extensions",
                "urllib3",
                "uvicorn",
                "wheel",
            )
        }
    )
)

_POPULAR_SET: frozenset[str] = frozenset(POPULAR_PYPI_PACKAGES)

# Known legitimate PyPI packages / companions whose names resemble popular packages
SAFE_RELATED_PYPI_PACKAGES: frozenset[str] = frozenset(
    canonicalize_name(name)
    for name in (
        "aiohttp-cors",
        "beautifulsoup",
        "boto",
        "cryptography-vectors",
        "django-cors-headers",
        "django-filter",
        "djangorestframework",
        "fastapi-cli",
        "flask-cors",
        "flask-login",
        "flask-sqlalchemy",
        "numpy-stl",
        "pillow-simd",
        "psycopg",
        "psycopg-binary",
        "pydantic-core",
        "pyjwt-key",
        "pytest-asyncio",
        "pytest-cov",
        "pytest-mock",
        "python-jose",
        "requests-oauthlib",
        "requests-toolbelt",
        "scikit-image",
        "torchaudio",
        "torchtext",
        "uvicorn-worker",
        "yaml",
    )
)


@dataclass(frozen=True)
class TyposquatMatch:
    """Heuristic similarity match between a candidate package and a popular PyPI package."""

    target_package: str
    similarity_score: float


def find_typosquat_match(
    canonical_name: str,
    *,
    threshold: float = 85.0,
) -> TyposquatMatch | None:
    """
    Compare a PEP 503-canonicalized package name against POPULAR_PYPI_PACKAGES.

    Canonical equality (e.g. ``scikit_learn`` -> ``scikit-learn``) and known
    legitimate companion packages are suppressed before fuzzy scoring.
    """
    normalized = canonicalize_name(canonical_name)
    if normalized in _POPULAR_SET or normalized in SAFE_RELATED_PYPI_PACKAGES:
        return None
    if len(normalized) < 4:
        return None

    best = process.extractOne(
        normalized,
        POPULAR_PYPI_PACKAGES,
        scorer=fuzz.ratio,
        score_cutoff=threshold,
    )
    if best is None:
        return None

    matched_name, score, _index = best
    if matched_name == normalized:
        return None
    return TyposquatMatch(
        target_package=str(matched_name),
        similarity_score=round(float(score), 1),
    )


def evaluate_typosquat_finding(
    dependency: ParsedDependency,
    *,
    pypi_result: PyPIVerificationResult | None = None,
    threshold: float = 85.0,
) -> ScannerFinding | None:
    """
    Build a heuristic TYPOSQUAT finding if ``dependency`` closely mimics a popular package.

    Severity and evidence incorporate public PyPI corroboration when available, while
    avoiding overclaiming either malice from similarity or safety from PyPI existence.
    """
    match = find_typosquat_match(dependency.canonical_name, threshold=threshold)
    if match is None:
        return None

    corroboration_note: str
    severity = Severity.MEDIUM

    if pypi_result is None:
        corroboration_note = (
            "Heuristic similarity signal only; PyPI metadata corroboration was not performed."
        )
        title = f"Potential typosquatting package '{dependency.raw_name}' near '{match.target_package}'"
    elif pypi_result.status == RegistryCheckStatus.NOT_FOUND_PACKAGE:
        severity = Severity.HIGH
        corroboration_note = (
            "Canonical package name was also not found on PyPI (HTTP 404); combined name "
            "similarity and registry absence is a strong typosquatting risk heuristic, though "
            "not definitive proof of malicious intent."
        )
        title = (
            f"Unverified typosquatting package '{dependency.raw_name}' near "
            f"'{match.target_package}' (not found on PyPI)"
        )
    elif pypi_result.status in (RegistryCheckStatus.VERIFIED, RegistryCheckStatus.NOT_FOUND_RELEASE):
        title = f"Potential typosquatting package '{dependency.raw_name}' near '{match.target_package}'"
        if pypi_result.release_count <= 2 and not pypi_result.has_summary and match.similarity_score >= 90.0:
            severity = Severity.HIGH
            corroboration_note = (
                f"Package exists on PyPI with minimal metadata "
                f"({pypi_result.release_count} release(s), empty summary); existence on PyPI "
                f"does not prove legitimacy, and manual verification is recommended."
            )
        else:
            severity = Severity.MEDIUM
            corroboration_note = (
                f"Package exists on PyPI ({pypi_result.release_count} release(s)); registry "
                f"existence alone does not rule out a lookalike package, nor does similarity "
                f"alone prove malice."
            )
    else:
        corroboration_note = (
            f"Heuristic similarity signal only; PyPI corroboration was incomplete "
            f"({pypi_result.status.value})."
        )
        title = f"Potential typosquatting package '{dependency.raw_name}' near '{match.target_package}'"

    evidence = (
        f"Canonical package '{dependency.canonical_name}' (declared as '{dependency.raw_name}') "
        f"has {match.similarity_score:.1f}% name similarity to popular PyPI package "
        f"'{match.target_package}'. {corroboration_note}"
    )

    return ScannerFinding(
        type=FindingType.TYPOSQUAT,
        severity=severity,
        file=dependency.file_path,
        line=dependency.line,
        title=title,
        evidence=evidence,
    )
