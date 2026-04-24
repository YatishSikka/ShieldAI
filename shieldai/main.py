"""ShieldAI: LLM Safety Gateway -- FastAPI application entry point."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from shieldai import __app_name__, __version__
from shieldai.db.database import init_db
from shieldai.gateway.pipeline import SafetyPipeline
from shieldai.gateway.router import router

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(name)-30s | %(levelname)-7s | %(message)s",
)
logger = logging.getLogger("shieldai")


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting %s v%s", __app_name__, __version__)
    await init_db()
    app.state.pipeline = SafetyPipeline()
    logger.info("Safety pipeline initialized")
    yield
    await app.state.pipeline.close()
    logger.info("Shutdown complete")


app = FastAPI(
    title=__app_name__,
    version=__version__,
    description="Drop-in LLM safety gateway with guardrails, PII redaction, and red teaming.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)


if __name__ == "__main__":
    import uvicorn
    from shieldai.config import get_settings

    settings = get_settings()
    uvicorn.run(
        "shieldai.main:app",
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level,
        reload=True,
    )
