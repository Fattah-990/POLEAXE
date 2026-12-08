from __future__ import annotations
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from .config import settings

connect_args = {"check_same_thread": False} if settings.DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(
    settings.DATABASE_URL,
    pool_pre_ping=True,
    connect_args=connect_args,
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    pass


def ensure_v107_schema_upgrades(db_engine=engine) -> None:
    """Idempotent schema upgrade for existing v1.0.6.x databases (users.token_version, totp_secret TEXT, audit_events.seq_no)."""
    insp = inspect(db_engine)
    tables = set(insp.get_table_names())
    dialect = db_engine.dialect.name

    with db_engine.begin() as conn:
        if "users" in tables:
            user_cols = {c["name"]: c for c in insp.get_columns("users")}
            if "token_version" not in user_cols:
                conn.execute(text("ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 1"))
            if dialect == "postgresql" and "totp_secret" in user_cols:
                col_type = str(user_cols["totp_secret"].get("type", "")).lower()
                if "varchar" in col_type or "character varying" in col_type:
                    conn.execute(text("ALTER TABLE users ALTER COLUMN totp_secret TYPE TEXT"))

        if "audit_events" in tables:
            audit_cols = {c["name"] for c in insp.get_columns("audit_events")}
            if "seq_no" not in audit_cols:
                conn.execute(text("ALTER TABLE audit_events ADD COLUMN seq_no INTEGER"))
                conn.execute(text("CREATE INDEX IF NOT EXISTS ix_audit_events_seq_no ON audit_events (seq_no)"))
                rows = conn.execute(
                    text("SELECT id FROM audit_events ORDER BY timestamp ASC, id ASC")
                ).fetchall()
                for idx, row in enumerate(rows, start=1):
                    conn.execute(
                        text("UPDATE audit_events SET seq_no = :seq WHERE id = :id"),
                        {"seq": idx, "id": row[0]},
                    )


        if "findings" in tables:
            finding_cols = {c["name"] for c in insp.get_columns("findings")}
            if "verification_spec_json" not in finding_cols:
                conn.execute(text("ALTER TABLE findings ADD COLUMN verification_spec_json JSON"))

    if "users" in tables and "recon_provider_configs" not in tables:
        from app.models.models import ReconProviderConfig
        ReconProviderConfig.__table__.create(bind=db_engine, checkfirst=True)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
