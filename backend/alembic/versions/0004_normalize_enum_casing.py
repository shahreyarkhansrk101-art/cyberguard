"""Normalize enum-backed column values to lowercase

Revision ID: 0004_normalize_enum_casing
Revises: 0003_network_fields
Create Date: 2026-06-22

Fixes a live data-corruption bug: app/models/models.py's StrEnum() helper
(used for scans.status, scans.scan_type, vulnerabilities.severity,
assets.asset_type, users.role, organizations.plan) had no
values_callable, so SQLAlchemy's Enum type bound/looked-up by member
NAME ("QUEUED") by default. But every raw-SQL write — Celery's
UPDATE scans SET status='running'/'failed'/'completed' in
app/workers/tasks.py, plus this migration's own original
server_default='queued'/'pending' — wrote the member VALUE (lowercase)
directly, bypassing that type entirely.

The result: any row ever touched by raw SQL (i.e. every scan that
actually ran, failed, completed, or was cancelled) has a lowercase
status that the ORM's read path — expecting an uppercase name — can't
map back to an enum member, raising
`LookupError: 'running' is not among the defined enum values` the
moment anything tries to read it.

The code fix (StrEnum now uses values_callable to bind/lookup by value,
matching what the raw SQL and the original server_default already did)
makes future reads/writes consistent. But it does NOT repair rows that
were written via the ORM's old NAME-based behavior before that fix —
those currently hold uppercase strings ("QUEUED", "ADMIN", etc.), which
will themselves become unreadable once the value-based lookup is the
one being used. This migration normalizes every existing row to
lowercase across every column affected by StrEnum(), so all rows are
consistent regardless of which code path wrote them.

Safe to run multiple times (idempotent — lower(x) of an already-lower
string is a no-op), and intentionally written as plain UPDATEs rather
than ORM operations so it works during the deploy window where the old
code may still be running against the same database.
"""
from alembic import op
import sqlalchemy as sa

revision = '0004_normalize_enum_casing'
down_revision = '0003_network_fields'
branch_labels = None
depends_on = None

# (table, column) pairs backed by StrEnum() in app/models/models.py
_ENUM_COLUMNS = [
    ("scans", "status"),
    ("scans", "scan_type"),
    ("vulnerabilities", "severity"),
    ("assets", "asset_type"),
    ("users", "role"),
    ("organizations", "plan"),
]


def upgrade():
    for table, column in _ENUM_COLUMNS:
        op.execute(
            sa.text(f'UPDATE "{table}" SET "{column}" = lower("{column}") '
                     f'WHERE "{column}" IS NOT NULL AND "{column}" != lower("{column}")')
        )


def downgrade():
    # No safe downgrade: we don't know which rows were originally
    # uppercase-by-ORM-bug vs. lowercase-by-raw-SQL before upgrade() ran,
    # so there's nothing meaningful to revert to. This migration only
    # normalizes casing; it doesn't change schema, so leaving downgrade
    # as a no-op doesn't strand the schema in a bad state either way.
    pass
