"""FastAPI application entry point for priority."""
from __future__ import annotations

from libs.common.app_factory import create_app

app = create_app("priority")
