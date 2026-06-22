"""Add port/service/protocol columns to vulnerabilities

Revision ID: 0003_network_fields
Revises: 0002_oauth
Create Date: 2026-06-21
"""
from alembic import op
import sqlalchemy as sa

revision = '0003_network_fields'
down_revision = '0002_oauth'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('vulnerabilities', sa.Column('port', sa.Integer(), nullable=True))
    op.add_column('vulnerabilities', sa.Column('service', sa.String(100), nullable=True))
    op.add_column('vulnerabilities', sa.Column('protocol', sa.String(10), nullable=True))
    op.create_index('ix_vulns_port', 'vulnerabilities', ['port'])


def downgrade():
    op.drop_index('ix_vulns_port', table_name='vulnerabilities')
    op.drop_column('vulnerabilities', 'protocol')
    op.drop_column('vulnerabilities', 'service')
    op.drop_column('vulnerabilities', 'port')
