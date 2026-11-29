"""Root and health check response schemas."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel


class RootResponse(BaseModel):
    """Response schema for the root GET / endpoint."""

    service: str
    version: str
    status: Literal["ok"] = "ok"
    docs_url: str = "/docs"
    health_url: str = "/health"


class HealthResponse(BaseModel):
    """Response schema for the GET /health endpoint."""

    status: Literal["ok"] = "ok"
    service: str
    version: str
    environment: str
    database_configured: bool
    timestamp: datetime
