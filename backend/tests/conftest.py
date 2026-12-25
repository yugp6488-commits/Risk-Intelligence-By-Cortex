"""Pytest fixtures using isolated SQLite database per test."""

from __future__ import annotations

import os
from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

os.environ["ENVIRONMENT"] = "test"
os.environ["DATABASE_URL"] = "sqlite:///:memory:"
os.environ["ALLOW_PUBLIC_REGISTRATION"] = "true"
os.environ["ENRICHMENT_LIVE_HTTP_ENABLED"] = "false"
os.environ["ML_ENABLED"] = "false"
os.environ["LLM_ENABLED"] = "false"

from app.database import models  # noqa: E402, F401
from app.database.session import Base, get_db  # noqa: E402
from app.main import app  # noqa: E402
from app.security.rate_limit import reset_login_rate_limits  # noqa: E402


@pytest.fixture()
def db_session() -> Generator[Session, None, None]:
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _enable_fk(dbapi_conn, _rec) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(bind=engine)
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, class_=Session)
    session = TestingSession()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture(autouse=True)
def _reset_rate_limiter() -> Generator[None, None, None]:
    reset_login_rate_limits()
    yield
    reset_login_rate_limits()


@pytest.fixture()
def client(db_session: Session) -> Generator[TestClient, None, None]:
    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as tc:
        yield tc
    app.dependency_overrides.clear()


def register_org(
    client: TestClient,
    *,
    name: str = "Acme Security",
    email: str = "admin@acme-cortex.io",
    password: str = "StrongPass123!",
) -> dict:
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "organization_name": name,
            "admin_email": email,
            "admin_full_name": "Admin User",
            "admin_password": password,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}
