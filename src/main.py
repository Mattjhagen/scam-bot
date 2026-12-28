import asyncio
import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware

from .config import settings
from .core.database import init_db
from .core import scam_database
from .core.database import SessionLocal
from .api.routes import router
from .api.messaging_routes import router as messaging_router
from .api.admin_routes import router as admin_router
from .api.platform_routes import router as platform_router
from .api.contact_routes import router as contact_router
from .api.settings_routes import router as settings_router
from .api.synthetic_routes import router as synthetic_router
from .api.security_routes import router as security_router
from .api.distribution_routes import router as distribution_router
from .api.showcase_routes import router as showcase_router
from .api.memory_routes import router as memory_router
from .api.voice_console_routes import router as voice_console_router
from .api.outbox_routes import router as outbox_router
from .api.inbox_routes import router as inbox_router
from .api.ai_routes import router as ai_router
from .api.notification_routes import router as notification_router
from .api.verification_routes import router as verification_router
from .core.cf_access import cloudflare_access_middleware
from .core.log_redaction import install_log_redaction
from .core.security import security_middleware
from .core import db_lease
from .messaging.personas import seed_personas
from .messaging.agent import resume_pending_webhook_events, resume_pending_generation_jobs
from .messaging import outbox, scheduler
from .ai import provider_manager
from .notifications import push as notifications_push

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")

logging.basicConfig(
    level=logging.INFO if not settings.DEBUG else logging.DEBUG,
    format="%(asctime)s %(levelname)s [scambot] %(name)s: %(message)s",
)
install_log_redaction()
logger = logging.getLogger("scambot")


@asynccontextmanager
async def lifespan(app: FastAPI):
    if settings.ENV == "production":
        from .config import validate_startup

        validate_startup()
    init_db()
    schema_report = getattr(__import__("src.core.database", fromlist=["LAST_SCHEMA_REPORT"]), "LAST_SCHEMA_REPORT", {})
    if schema_report.get("upgraded"):
        logger.info("[STARTUP] Schema compatibility upgrades: %s", schema_report["upgraded"])
    # Push secret/configuration checks. In production a missing or changed key never
    # silently replaces existing subscriptions; startup fails with a clear code list.
    try:
        from .notifications import push as _push_check
        push_errors = _push_check.validate_startup_configuration(require_database=True)
        if push_errors:
            message = "Push notification configuration is not safe to start: " + ", ".join(push_errors)
            if settings.ENV == "production":
                logger.error("[STARTUP] %s", message)
                raise RuntimeError(message)
            logger.warning("[STARTUP] %s", message)
    except RuntimeError:
        raise
    except Exception as exc:
        logger.warning("[STARTUP] Push configuration check failed: %s", type(exc).__name__)
    # Worker leadership: one live database lease runs background dispatch loops. Other
    # API processes continue to serve requests. This is a database lease, not an env flag.
    try:
        leader = db_lease.claim_worker_leader()
        logger.info("[STARTUP] Worker leader lease acquired: %s (%s)", leader, db_lease.INSTANCE_ID)
    except Exception as exc:
        logger.warning("[STARTUP] Worker leader lease failed: %s", type(exc).__name__)
    leader_task = asyncio.create_task(db_lease.leader_heartbeat_loop())
    db = SessionLocal()
    try:
        result = scam_database.seed_database(db)
        logger.info("[STARTUP] Seed: %s", result)
        persona_result = seed_personas(db)
        logger.info("[STARTUP] Personas: %s", persona_result)
    finally:
        db.close()
    # Recover the outbox after a restart: release only expired leases held by a dead
    # worker and flag stale submissions as unknown. Never retries uncertain outcomes.
    try:
        logger.info("[STARTUP] Outbox recovery: %s", outbox.recover_outbox())
    except Exception as exc:
        logger.warning("[STARTUP] Outbox recovery failed: %s", type(exc).__name__)
    # AI generation jobs: hold uncertain in-flight calls for review, then resume
    # queued/due/drafted jobs. Never retries an unknown generation automatically.
    try:
        logger.info("[STARTUP] AI generation recovery: %s", provider_manager.recover_generation_jobs())
    except Exception as exc:
        logger.warning("[STARTUP] AI generation recovery failed: %s", type(exc).__name__)
    # Scheduled follow-ups: sync linked statuses from the outbox. Never resend unknown outcomes.
    try:
        logger.info("[STARTUP] Scheduled follow-up recovery: %s", scheduler.recover_scheduled_actions())
    except Exception as exc:
        logger.warning("[STARTUP] Scheduled follow-up recovery failed: %s", type(exc).__name__)
    # Resume message webhook events accepted but not finished before a crash/restart.
    resume_task = asyncio.create_task(resume_pending_webhook_events())
    resume_jobs_task = asyncio.create_task(resume_pending_generation_jobs())
    outbox_task = None
    if getattr(settings, "OUTBOX_ENABLED", True) and getattr(settings, "OUTBOX_WORKER_ENABLED", True):
        outbox_task = asyncio.create_task(outbox.outbox_worker_loop())
    generation_task = None
    if getattr(settings, "AI_GENERATION_WORKER_ENABLED", True):
        generation_task = asyncio.create_task(provider_manager.generation_worker_loop())
    scheduler_task = None
    if getattr(settings, "FOLLOWUP_WORKER_ENABLED", True):
        scheduler_task = asyncio.create_task(scheduler.scheduler_worker_loop())
    notification_task = None
    if getattr(settings, "PUSH_WORKER_ENABLED", True):
        notification_task = asyncio.create_task(notifications_push.notification_worker_loop())
    try:
        yield
    finally:
        for task in (resume_task, resume_jobs_task, outbox_task, generation_task, scheduler_task, notification_task, leader_task):
            if task is None:
                continue
            if not task.done():
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass


app = FastAPI(
    title="PackieAI",
    description="PackieAI — scam intelligence and threat operations platform",
    version="1.0.0",
    lifespan=lifespan,
    docs_url=None if settings.ENV == "production" else "/docs",
    redoc_url=None if settings.ENV == "production" else "/redoc",
)

# CORS is only for the same host. The dashboard is same-origin and needs no CORS.
# Never allow plain http or arbitrary origins in production.
allowed_origins = []
if settings.PUBLIC_HOST:
    allowed_origins.append(f"https://{settings.PUBLIC_HOST}")
# Public marketing site fetches the read-only approved showcase feed.
allowed_origins.extend(["https://packieai.help", "https://www.packieai.help"])
if settings.ENV != "production":
    allowed_origins.append("http://localhost:8000")

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["X-API-Key", "Content-Type", "Cf-Access-Jwt-Assertion", "X-PackieAI-CSRF"],
)

# Order: security middleware is added last, so it runs first and adds headers to every
# response (including Cloudflare Access rejections).
app.middleware("http")(cloudflare_access_middleware)
app.middleware("http")(security_middleware)

app.mount("/dashboard", StaticFiles(directory=STATIC_DIR, html=True), name="dashboard")


@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    return FileResponse(os.path.join(STATIC_DIR, "favicon.svg"), media_type="image/svg+xml")

app.include_router(router)
app.include_router(messaging_router)
app.include_router(admin_router)
app.include_router(platform_router)
app.include_router(contact_router)
app.include_router(memory_router)
app.include_router(outbox_router)
app.include_router(inbox_router)
app.include_router(ai_router)
app.include_router(notification_router)
app.include_router(verification_router)

app.include_router(voice_console_router)
app.include_router(settings_router)
app.include_router(synthetic_router)
app.include_router(security_router)
app.include_router(distribution_router)
app.include_router(showcase_router)


@app.get("/")
async def root():
    if settings.ENV == "production":
        # Do not publish the route inventory to unauthenticated visitors.
        return {"service": "PackieAI", "status": "running"}
    return {
        "service": "PackieAI",
        "version": "1.0.0",
        "status": "running",
        "endpoints": {
            "health": "GET /health",
            "voice_webhook": "/telephony/voice",
            "media_stream": "/telephony/media-stream",
            "dashboard": "/dashboard/",
            "api_docs": "/docs",
            "register_user": "POST /api/users",
            "submit_report": "POST /api/scam-reports",
            "list_scams": "GET /api/scam-numbers",
            "list_calls": "GET /api/calls",
            "call_detail": "GET /api/calls/{call_sid}",
            "export_transcript": "GET /api/calls/{call_sid}/export",
            "bulk_import": "POST /api/scam-numbers/bulk-import",
            "scam_types": "GET /api/scam-types",
            "photon_webhook": "POST /webhooks/photon",
            "tracked_link": "GET /t/{token}",
            "conversations": "GET /api/conversations",
            "personas": "GET /api/personas",
            "users": "GET /api/users",
            "intel_pools": "GET /api/intel/pools",
            "export_scammers_csv": "GET /api/export/scammers.csv",
        },
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("src.main:app", host="0.0.0.0", port=8000, reload=settings.DEBUG)
