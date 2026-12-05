"""FastAPI application entrypoint with lifespan initialization, deterministic seeding, and SPA serving."""

from __future__ import annotations

import logging
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from yubi_safety.api.router import api_router
from yubi_safety.api.middleware import RequestSizeLimitMiddleware
from yubi_safety.benchmark.runner import BenchmarkCoordinator
from yubi_safety.config import Settings, get_settings
from yubi_safety.core.engine import SafetyAuditEngine
from yubi_safety.db.repositories import SafetyRepository
from yubi_safety.db.seed import seed_initial_data
from yubi_safety.db.session import DatabaseManager


def create_app(settings_override: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    settings = settings_override or get_settings()

    logging.basicConfig(
        level=getattr(logging, settings.log_level.upper(), logging.INFO),
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
        if settings.api_token is None:
            raise RuntimeError("YUBI_API_TOKEN must be configured before starting the API")
        db = DatabaseManager(settings.database_url)
        db.create_all()
        engine = SafetyAuditEngine(
            contextual_mode=settings.contextual_mode,
            rule_timeout_ms=settings.rule_timeout_ms,
            max_turns=settings.max_turns_per_call,
            max_turn_chars=settings.max_turn_chars,
        )
        repo = SafetyRepository(db=db, engine=engine)
        bench_coordinator = BenchmarkCoordinator(db=db, repo=repo, engine=engine)

        app.state.settings = settings
        app.state.db = db
        app.state.engine = engine
        app.state.repo = repo
        app.state.bench_coordinator = bench_coordinator

        if settings.seed_on_startup:
            seed_initial_data(repo, settings.data_dir)
        if settings.retention_days is not None:
            purged = repo.purge_expired_calls(settings.retention_days)
            logging.getLogger(__name__).info(
                "Retention policy removed %s calls older than %s days",
                purged,
                settings.retention_days,
            )

        try:
            yield
        finally:
            db.dispose()

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        lifespan=lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:8000",
            "http://127.0.0.1:8000",
        ],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_middleware(
        RequestSizeLimitMiddleware,
        max_bytes=settings.max_request_body_bytes,
    )
    app.include_router(api_router, prefix=settings.api_prefix)

    dist_dir: Path = settings.resolved_frontend_dist
    index_html = dist_dir / "index.html"
    if index_html.exists():
        assets_dir = dist_dir / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="frontend_assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        def serve_spa(full_path: str) -> FileResponse:
            if full_path.startswith("api/") or full_path == "api":
                raise HTTPException(status_code=404, detail="API endpoint not found")
            candidate = (dist_dir / full_path).resolve()
            if full_path and candidate.is_file() and dist_dir.resolve() in candidate.parents:
                return FileResponse(str(candidate))
            return FileResponse(str(index_html))

    return app


app = create_app()
