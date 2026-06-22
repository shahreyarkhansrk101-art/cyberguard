"""Add OAuth login support (Google / Facebook)

Revision ID: 0002_oauth
Revises: 0001_initial
Create Date: 2026-06-20
"""
from alembic import op
import sqlalchemy as sa

revision = '0002_oauth'
down_revision = '0001_initial'
branch_labels = None
depends_on = None


def upgrade():
    # OAuth-only accounts never set a password.
    op.alter_column('users', 'password_hash', existing_type=sa.String(255), nullable=True)

    op.add_column('users', sa.Column('oauth_provider', sa.String(20), nullable=True))
    op.add_column('users', sa.Column('oauth_id', sa.String(255), nullable=True))
    op.add_column('users', sa.Column('avatar_url', sa.String(500), nullable=True))

    # Partial unique index: only enforced where oauth_id IS NOT NULL, so
    # password-only accounts (which all have oauth_id = NULL) don't collide
    # with each other under a normal unique constraint.
    op.create_index(
        'ix_users_oauth_identity', 'users',
        ['oauth_provider', 'oauth_id'],
        unique=True,
        postgresql_where=sa.text('oauth_id IS NOT NULL'),
    )


def downgrade():
    op.drop_index('ix_users_oauth_identity', table_name='users')
    op.drop_column('users', 'avatar_url')
    op.drop_column('users', 'oauth_id')
    op.drop_column('users', 'oauth_provider')
    op.alter_column('users', 'password_hash', existing_type=sa.String(255), nullable=False)
