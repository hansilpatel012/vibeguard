"""RepositoryManifest assembly from metadata, extraction stats, and discovered files."""

from app.ingestion.file_discovery import DiscoveryResult
from app.ingestion.zip_extractor import ExtractionStats
from app.schemas.repository import (
    FileClassification,
    GitHubRepoMetadata,
    RepositoryManifest,
)


def build_repository_manifest(
    *,
    metadata: GitHubRepoMetadata,
    downloaded_bytes: int,
    extraction_stats: ExtractionStats,
    discovery: DiscoveryResult,
    ingestion_duration_seconds: float,
) -> RepositoryManifest:
    """Build a public-safe, structured RepositoryManifest for downstream scanners."""
    sorted_files = sorted(discovery.files, key=lambda item: item.relative_path)
    dependency_manifests = [
        item.relative_path
        for item in sorted_files
        if item.classification == FileClassification.DEPENDENCY_MANIFEST
    ]
    ai_config_files = [
        item.relative_path
        for item in sorted_files
        if item.classification == FileClassification.AI_CONFIG
    ]

    return RepositoryManifest(
        metadata=metadata,
        commit_sha=metadata.commit_sha,
        downloaded_bytes=downloaded_bytes,
        extracted_bytes=extraction_stats.extracted_bytes,
        total_files=discovery.total_files,
        eligible_file_count=len(sorted_files),
        skipped_file_count=discovery.skipped_file_count,
        excluded_relevant_by_type=dict(discovery.excluded_relevant_by_type),
        excluded_relevant_reasons=dict(discovery.excluded_relevant_reasons),
        unsupported_source_file_count=discovery.unsupported_source_file_count,
        unsupported_source_extensions=dict(discovery.unsupported_source_extensions),
        dependency_manifests=dependency_manifests,
        ai_config_files=ai_config_files,
        files=sorted_files,
        ingestion_duration_seconds=round(max(0.0, ingestion_duration_seconds), 4),
        warnings=discovery.warnings,
    )
