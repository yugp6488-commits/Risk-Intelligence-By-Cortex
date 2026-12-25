"""Initial schema for Cortex AI Vulnerability Prioritizer.

Creates all core blueprint tables directly from SQLAlchemy metadata to ensure
exact parity with ORM definitions.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-25
"""

from __future__ import annotations

from alembic import op

from app.database import models  # noqa: F401
from app.database.session import Base

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)


def downgrade() -> None:
    bind = op.get_bind()
    Base.metadata.drop_all(bind=bind)
