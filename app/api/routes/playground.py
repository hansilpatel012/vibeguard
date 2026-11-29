"""Authenticated bounded ephemeral POST /playground static snippet analysis route."""

from fastapi import APIRouter, Depends

from app.api.dependencies import enforce_playground_rate_limit, get_playground_service
from app.core.auth import AuthenticatedUser, get_current_user
from app.schemas.common import ErrorResponse
from app.schemas.playground import PlaygroundScanRequest, PlaygroundScanResponse
from app.services.playground_service import PlaygroundService

router = APIRouter(tags=["Playground"])


@router.post(
    "/playground",
    response_model=PlaygroundScanResponse,
    summary="Run bounded ephemeral static security analysis on a source snippet",
    responses={
        401: {"model": ErrorResponse, "description": "Authentication required or invalid token"},
        413: {"model": ErrorResponse, "description": "Request body exceeds configured byte limit"},
        422: {"model": ErrorResponse, "description": "Invalid language, filename, or oversized snippet"},
        429: {"model": ErrorResponse, "description": "Playground rate limit or concurrency cap exceeded"},
        504: {"model": ErrorResponse, "description": "Playground static analysis timed out"},
    },
)
async def analyze_playground_snippet(
    payload: PlaygroundScanRequest,
    _current_user: AuthenticatedUser = Depends(get_current_user),
    _rate_limit: None = Depends(enforce_playground_rate_limit),
    playground_service: PlaygroundService = Depends(get_playground_service),
) -> PlaygroundScanResponse:
    """Analyze a single source snippet ephemerally without execution or database persistence."""
    return await playground_service.analyze_snippet(payload)
