from __future__ import annotations
from contextlib import asynccontextmanager
from urllib.parse import urlparse

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.v1.routes import router as v1_router
from app.api.v1.v104_routes import router as v104_router
from app.core.config import settings
from app.core.database import Base, SessionLocal, engine, ensure_v107_schema_upgrades
from app.core.security import hash_password
from app.models.models import User, Workspace
from app.services.repositories import ensure_default_resources


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings.validate_startup_security()
    Base.metadata.create_all(bind=engine)
    ensure_v107_schema_upgrades(engine)

    db = SessionLocal()
    try:
        ensure_default_resources(db)
        if settings.DEFAULT_ADMIN_PASSWORD:
            existing = db.query(User).filter(User.email == settings.DEFAULT_ADMIN_EMAIL.lower()).first()
            if not existing:
                admin = User(
                    email=settings.DEFAULT_ADMIN_EMAIL.lower(),
                    full_name="POLEAXE Operator",
                    password_hash=hash_password(settings.DEFAULT_ADMIN_PASSWORD),
                )
                db.add(admin)
                db.commit()
                db.refresh(admin)
                db.add(Workspace(owner_id=admin.id, name="Primary Security Workspace"))
                db.commit()
    finally:
        db.close()
    yield


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    lifespan=lifespan,
)

origins = [o.strip() for o in settings.CORS_ORIGINS.split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


@app.middleware("http")
async def csrf_origin_guard(request: Request, call_next):
    """
    Fail-closed CSRF protection for cookie-authenticated state-changing requests (F-07):
    - Requires Origin or Referer header to be present on POST/PUT/PATCH/DELETE with session cookie.
    - Rejects missing or untrusted Origin/Referer with HTTP 403.
    """
    if request.method in ("POST", "PUT", "PATCH", "DELETE") and "poleaxe_session" in request.cookies:
        origin = request.headers.get("origin")
        referer = request.headers.get("referer")
        host = (request.headers.get("host") or "").lower()
        allowed_origins = set(o.rstrip("/").lower() for o in origins)

        source = origin or referer
        if not source:
            return JSONResponse(
                status_code=403,
                content={"detail": "CSRF validation failed: missing Origin or Referer header."},
            )
        parsed = urlparse(source)
        src_scheme = (parsed.scheme or "").lower()
        src_origin = f"{src_scheme}://{parsed.netloc}".lower()
        src_host = (parsed.netloc or "").lower()
        is_local_host = host.split(":", 1)[0] in ("localhost", "127.0.0.1", "testserver")
        if not src_scheme or not parsed.netloc or (src_origin not in allowed_origins and src_host != host):
            return JSONResponse(
                status_code=403,
                content={"detail": "CSRF validation failed: untrusted Origin header."},
            )
        if settings.COOKIE_SECURE and not is_local_host and src_scheme != "https":
            return JSONResponse(
                status_code=403,
                content={"detail": "CSRF validation failed: HTTPS Origin required when COOKIE_SECURE is enabled."},
            )
    return await call_next(request)


@app.get("/health")
def health():
    return {"status": "ok", "service": "poleaxe-control-plane", "version": settings.APP_VERSION}


app.include_router(v1_router, prefix=settings.API_V1_PREFIX)
app.include_router(v104_router, prefix=settings.API_V1_PREFIX)
