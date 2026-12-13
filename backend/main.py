from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.core.config import get_settings
from app.core.logging_config import configure_logging
from app.core.middleware import ObservabilityAndSecurityMiddleware
from app.db.mongodb import mongodb
from app.db.redis import redis_client
from app.routers import auth, cases, discovery, jobs, scanner
from app.services.job_service import get_async_pipeline_status


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging()
    cfg = get_settings()
    cfg.validate_runtime_settings()
    await mongodb.connect()
    await redis_client.connect()
    yield
    await mongodb.close()
    await redis_client.close()


def create_app() -> FastAPI:
    configure_logging()
    cfg = get_settings()
    application = FastAPI(
        title="VeriShade API",
        description="Universal Trust & Authenticity Intelligence System",
        version=cfg.VERSION,
        lifespan=lifespan,
    )

    application.include_router(
        auth.auth_router,
        prefix=f"{cfg.API_V1_STR}/auth",
        tags=["auth"],
    )
    application.include_router(
        auth.admin_router,
        prefix=f"{cfg.API_V1_STR}/admin",
        tags=["admin"],
    )
    application.include_router(
        cases.router,
        prefix=f"{cfg.API_V1_STR}/cases",
        tags=["cases"],
    )
    application.include_router(scanner.router, prefix=cfg.API_V1_STR, tags=["scanner"])
    application.include_router(
        jobs.router,
        prefix=f"{cfg.API_V1_STR}/jobs",
        tags=["jobs"],
    )
    application.include_router(
        discovery.router,
        prefix=f"{cfg.API_V1_STR}/discovery",
        tags=["discovery"],
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=[
            "X-Request-ID",
            "X-Next-Cursor",
            "X-VeriShade-Package-Id",
            "X-VeriShade-Manifest-SHA256",
            "X-VeriShade-Integrity-Level",
            "X-VeriShade-Signing-Key-SHA256",
            "X-VeriShade-Signing-Key-Id",
            "X-VeriShade-Report-SHA256",
        ],
    )
    application.add_middleware(ObservabilityAndSecurityMiddleware)

    @application.get("/")
    async def root():
        return {"message": "Welcome to VeriShade Trust Engine API"}

    @application.get("/health/live")
    @application.get(f"{cfg.API_V1_STR}/health/live", include_in_schema=False)
    async def liveness_check():
        current = get_settings()
        return {
            "status": "alive",
            "service": "verishade-api",
            "version": current.VERSION,
        }

    async def _evaluate_readiness() -> JSONResponse:
        current = get_settings()
        mongo_ok = await mongodb.ping()
        redis_ok = await redis_client.ping()
        redis_required = current.is_production
        ready = mongo_ok and (redis_ok or not redis_required)
        async_status = await get_async_pipeline_status(mongodb.db if mongo_ok else None)
        payload = {
            "status": "healthy" if ready else "unavailable",
            "ready": ready,
            "environment": current.VERISHADE_ENV,
            "version": current.VERSION,
            "dependencies": {
                "mongodb": {
                    "status": "connected" if mongo_ok else "unavailable",
                    "required": True,
                },
                "redis": {
                    "status": "connected" if redis_ok else "unavailable",
                    "required": redis_required,
                },
            },
            "async_jobs": {
                "worker_available": async_status["worker_available"],
                "active_workers": async_status["active_workers"],
                "required": False,
            },
        }
        return JSONResponse(status_code=200 if ready else 503, content=payload)

    @application.get("/health/ready")
    @application.get(f"{cfg.API_V1_STR}/health/ready", include_in_schema=False)
    async def readiness_check():
        return await _evaluate_readiness()

    @application.get("/health")
    async def health_check():
        return await _evaluate_readiness()

    return application


app = create_app()
