"""Initial schema - create all tables

Revision ID: 0001_initial
Create Date: 2024-01-01
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = '0001_initial'
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.execute('CREATE EXTENSION IF NOT EXISTS "uuid-ossp"')

    op.create_table('organizations',
        sa.Column('id', postgresql.UUID(), server_default=sa.text('uuid_generate_v4()'), primary_key=True),
        sa.Column('name', sa.String(200), nullable=False),
        sa.Column('slug', sa.String(100), unique=True, nullable=False),
        sa.Column('plan', sa.String(50), server_default='free'),
        sa.Column('scans_used', sa.Integer(), server_default='0'),
        sa.Column('scans_reset', sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column('stripe_customer_id', sa.String(100)),
        sa.Column('stripe_subscription_id', sa.String(100)),
        sa.Column('subscription_status', sa.String(50), server_default='inactive'),
        sa.Column('settings', postgresql.JSONB(), server_default='{}'),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True)),
    )

    op.create_table('users',
        sa.Column('id', postgresql.UUID(), server_default=sa.text('uuid_generate_v4()'), primary_key=True),
        sa.Column('org_id', postgresql.UUID(), sa.ForeignKey('organizations.id', ondelete='CASCADE')),
        sa.Column('email', sa.String(255), unique=True, nullable=False),
        sa.Column('username', sa.String(50), unique=True, nullable=False),
        sa.Column('full_name', sa.String(200), server_default=''),
        sa.Column('password_hash', sa.String(255), nullable=False),
        sa.Column('role', sa.String(50), server_default='analyst'),
        sa.Column('avatar_color', sa.String(10), server_default='#00d4ff'),
        sa.Column('is_active', sa.Boolean(), server_default='true'),
        sa.Column('email_verified', sa.Boolean(), server_default='false'),
        sa.Column('verify_token', sa.String(200)),
        sa.Column('totp_secret', sa.String(100)),
        sa.Column('totp_enabled', sa.Boolean(), server_default='false'),
        sa.Column('totp_backup_codes', postgresql.JSONB(), server_default='[]'),
        sa.Column('reset_token', sa.String(200)),
        sa.Column('reset_token_exp', sa.DateTime(timezone=True)),
        sa.Column('login_attempts', sa.Integer(), server_default='0'),
        sa.Column('locked_until', sa.DateTime(timezone=True)),
        sa.Column('last_login', sa.DateTime(timezone=True)),
        sa.Column('last_ip', sa.String(50)),
        sa.Column('preferences', postgresql.JSONB(), server_default='{}'),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True)),
    )
    op.create_index('ix_users_email', 'users', ['email'])
    op.create_index('ix_users_username', 'users', ['username'])

    op.create_table('api_keys',
        sa.Column('id', postgresql.UUID(), server_default=sa.text('uuid_generate_v4()'), primary_key=True),
        sa.Column('user_id', postgresql.UUID(), sa.ForeignKey('users.id', ondelete='CASCADE'), nullable=False),
        sa.Column('key_hash', sa.String(255), unique=True, nullable=False),
        sa.Column('key_prefix', sa.String(20), nullable=False),
        sa.Column('label', sa.String(100)),
        sa.Column('scopes', postgresql.JSONB(), server_default='[]'),
        sa.Column('last_used', sa.DateTime(timezone=True)),
        sa.Column('expires_at', sa.DateTime(timezone=True)),
        sa.Column('is_active', sa.Boolean(), server_default='true'),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
    )

    op.create_table('projects',
        sa.Column('id', postgresql.UUID(), server_default=sa.text('uuid_generate_v4()'), primary_key=True),
        sa.Column('org_id', postgresql.UUID(), sa.ForeignKey('organizations.id', ondelete='CASCADE'), nullable=False),
        sa.Column('name', sa.String(200), nullable=False),
        sa.Column('description', sa.Text(), server_default=''),
        sa.Column('color', sa.String(10), server_default='#00d4ff'),
        sa.Column('is_archived', sa.Boolean(), server_default='false'),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True)),
    )

    op.create_table('assets',
        sa.Column('id', postgresql.UUID(), server_default=sa.text('uuid_generate_v4()'), primary_key=True),
        sa.Column('org_id', postgresql.UUID(), sa.ForeignKey('organizations.id', ondelete='CASCADE'), nullable=False),
        sa.Column('project_id', postgresql.UUID(), sa.ForeignKey('projects.id', ondelete='SET NULL')),
        sa.Column('name', sa.String(500), nullable=False),
        sa.Column('asset_type', sa.String(50), nullable=False),
        sa.Column('value', sa.String(500), nullable=False),
        sa.Column('tags', postgresql.JSONB(), server_default='[]'),
        sa.Column('risk_score', sa.Float(), server_default='0'),
        sa.Column('criticality', sa.String(20), server_default='medium'),
        sa.Column('metadata', postgresql.JSONB(), server_default='{}'),
        sa.Column('last_scanned', sa.DateTime(timezone=True)),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True)),
        sa.UniqueConstraint('org_id', 'value', name='uq_org_asset_value'),
    )
    op.create_index('ix_assets_org_type', 'assets', ['org_id', 'asset_type'])

    op.create_table('scans',
        sa.Column('id', postgresql.UUID(), server_default=sa.text('uuid_generate_v4()'), primary_key=True),
        sa.Column('org_id', postgresql.UUID(), sa.ForeignKey('organizations.id', ondelete='CASCADE'), nullable=False),
        sa.Column('project_id', postgresql.UUID(), sa.ForeignKey('projects.id', ondelete='SET NULL')),
        sa.Column('asset_id', postgresql.UUID(), sa.ForeignKey('assets.id', ondelete='SET NULL')),
        sa.Column('created_by_id', postgresql.UUID(), sa.ForeignKey('users.id', ondelete='SET NULL')),
        sa.Column('target_url', sa.String(2000), nullable=False),
        sa.Column('label', sa.String(200)),
        sa.Column('scan_type', sa.String(50), server_default='dast'),
        sa.Column('modules', postgresql.JSONB(), server_default='[]'),
        sa.Column('status', sa.String(50), server_default='queued'),
        sa.Column('celery_task_id', sa.String(200)),
        sa.Column('progress', sa.Integer(), server_default='0'),
        sa.Column('vuln_count', sa.Integer(), server_default='0'),
        sa.Column('severity_summary', postgresql.JSONB(), server_default='{}'),
        sa.Column('risk_score', sa.Integer(), server_default='0'),
        sa.Column('grade', sa.String(2), server_default='?'),
        sa.Column('error_message', sa.Text()),
        sa.Column('config', postgresql.JSONB(), server_default='{}'),
        sa.Column('scan_duration_ms', sa.BigInteger()),
        sa.Column('pages_crawled', sa.Integer(), server_default='0'),
        sa.Column('endpoints_found', sa.Integer(), server_default='0'),
        sa.Column('started_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column('completed_at', sa.DateTime(timezone=True)),
        sa.Column('scheduled_at', sa.DateTime(timezone=True)),
        sa.Column('next_scan_at', sa.DateTime(timezone=True)),
    )
    op.create_index('ix_scans_org_status', 'scans', ['org_id', 'status'])
    op.create_index('ix_scans_org_started', 'scans', ['org_id', 'started_at'])

    op.create_table('vulnerabilities',
        sa.Column('id', postgresql.UUID(), server_default=sa.text('uuid_generate_v4()'), primary_key=True),
        sa.Column('scan_id', postgresql.UUID(), sa.ForeignKey('scans.id', ondelete='CASCADE'), nullable=False),
        sa.Column('vuln_type', sa.String(100), nullable=False),
        sa.Column('category', sa.String(100)),
        sa.Column('severity', sa.String(50), nullable=False),
        sa.Column('owasp', sa.String(30)),
        sa.Column('cwe', sa.String(20)),
        sa.Column('cvss_score', sa.Float(), server_default='0'),
        sa.Column('cvss_vector', sa.String(100)),
        sa.Column('epss_score', sa.Float()),
        sa.Column('cve_ids', postgresql.JSONB(), server_default='[]'),
        sa.Column('title', sa.String(500), nullable=False),
        sa.Column('description', sa.Text()),
        sa.Column('evidence', sa.Text()),
        sa.Column('request_raw', sa.Text()),
        sa.Column('response_raw', sa.Text()),
        sa.Column('screenshot_path', sa.String(500)),
        sa.Column('affected_url', sa.String(2000)),
        sa.Column('parameter', sa.String(200)),
        sa.Column('payload', sa.Text()),
        sa.Column('remediation', sa.Text()),
        sa.Column('references', postgresql.JSONB(), server_default='[]'),
        sa.Column('mitre_tactics', postgresql.JSONB(), server_default='[]'),
        sa.Column('mitre_techniques', postgresql.JSONB(), server_default='[]'),
        sa.Column('compliance_refs', postgresql.JSONB(), server_default='{}'),
        sa.Column('ai_explanation', sa.Text()),
        sa.Column('ai_remediation', sa.Text()),
        sa.Column('false_positive', sa.Boolean(), server_default='false'),
        sa.Column('acknowledged', sa.Boolean(), server_default='false'),
        sa.Column('jira_ticket_id', sa.String(50)),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True)),
    )
    op.create_index('ix_vulns_scan_severity', 'vulnerabilities', ['scan_id', 'severity'])

    op.create_table('reports',
        sa.Column('id', postgresql.UUID(), server_default=sa.text('uuid_generate_v4()'), primary_key=True),
        sa.Column('scan_id', postgresql.UUID(), sa.ForeignKey('scans.id', ondelete='CASCADE'), unique=True, nullable=False),
        sa.Column('report_type', sa.String(50), server_default='pdf'),
        sa.Column('file_path', sa.String(500)),
        sa.Column('file_size', sa.BigInteger()),
        sa.Column('include_exec', sa.Boolean(), server_default='true'),
        sa.Column('include_tech', sa.Boolean(), server_default='true'),
        sa.Column('include_evidence', sa.Boolean(), server_default='true'),
        sa.Column('generated_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
    )

    op.create_table('scheduled_scans',
        sa.Column('id', postgresql.UUID(), server_default=sa.text('uuid_generate_v4()'), primary_key=True),
        sa.Column('org_id', postgresql.UUID(), sa.ForeignKey('organizations.id', ondelete='CASCADE'), nullable=False),
        sa.Column('asset_id', postgresql.UUID(), sa.ForeignKey('assets.id', ondelete='CASCADE'), nullable=False),
        sa.Column('project_id', postgresql.UUID(), sa.ForeignKey('projects.id', ondelete='SET NULL')),
        sa.Column('name', sa.String(200)),
        sa.Column('cron_expr', sa.String(100), nullable=False),
        sa.Column('modules', postgresql.JSONB(), server_default='[]'),
        sa.Column('config', postgresql.JSONB(), server_default='{}'),
        sa.Column('is_active', sa.Boolean(), server_default='true'),
        sa.Column('last_run', sa.DateTime(timezone=True)),
        sa.Column('next_run', sa.DateTime(timezone=True)),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
    )

    op.create_table('notifications',
        sa.Column('id', postgresql.UUID(), server_default=sa.text('uuid_generate_v4()'), primary_key=True),
        sa.Column('user_id', postgresql.UUID(), sa.ForeignKey('users.id', ondelete='CASCADE'), nullable=False),
        sa.Column('title', sa.String(500), nullable=False),
        sa.Column('body', sa.Text()),
        sa.Column('ntype', sa.String(50), server_default='info'),
        sa.Column('scan_id', postgresql.UUID(), sa.ForeignKey('scans.id', ondelete='SET NULL')),
        sa.Column('read', sa.Boolean(), server_default='false'),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index('ix_notifs_user', 'notifications', ['user_id'])

    op.create_table('activity_logs',
        sa.Column('id', postgresql.UUID(), server_default=sa.text('uuid_generate_v4()'), primary_key=True),
        sa.Column('user_id', postgresql.UUID(), sa.ForeignKey('users.id', ondelete='SET NULL')),
        sa.Column('org_id', postgresql.UUID(), sa.ForeignKey('organizations.id', ondelete='CASCADE')),
        sa.Column('action', sa.String(100), nullable=False),
        sa.Column('resource', sa.String(100)),
        sa.Column('resource_id', sa.String(200)),
        sa.Column('detail', postgresql.JSONB(), server_default='{}'),
        sa.Column('ip_address', sa.String(50)),
        sa.Column('user_agent', sa.String(500)),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index('ix_activity_user', 'activity_logs', ['user_id'])

    op.create_table('integrations',
        sa.Column('id', postgresql.UUID(), server_default=sa.text('uuid_generate_v4()'), primary_key=True),
        sa.Column('org_id', postgresql.UUID(), sa.ForeignKey('organizations.id', ondelete='CASCADE'), nullable=False),
        sa.Column('itype', sa.String(50), nullable=False),
        sa.Column('name', sa.String(200)),
        sa.Column('config', postgresql.JSONB(), server_default='{}'),
        sa.Column('is_active', sa.Boolean(), server_default='true'),
        sa.Column('last_used', sa.DateTime(timezone=True)),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint('org_id', 'itype', name='uq_org_integration_type'),
    )

    op.create_table('payments',
        sa.Column('id', postgresql.UUID(), server_default=sa.text('uuid_generate_v4()'), primary_key=True),
        sa.Column('org_id', postgresql.UUID(), sa.ForeignKey('organizations.id', ondelete='CASCADE'), nullable=False),
        sa.Column('stripe_session_id', sa.String(200)),
        sa.Column('stripe_payment_intent', sa.String(200)),
        sa.Column('stripe_invoice_id', sa.String(200)),
        sa.Column('amount_cents', sa.Integer()),
        sa.Column('currency', sa.String(10), server_default='usd'),
        sa.Column('plan', sa.String(50)),
        sa.Column('status', sa.String(50), server_default='pending'),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index('ix_payments_org', 'payments', ['org_id'])


def downgrade():
    for table in ['payments','integrations','activity_logs','notifications',
                  'scheduled_scans','reports','vulnerabilities','scans',
                  'assets','projects','api_keys','users','organizations']:
        op.drop_table(table)
