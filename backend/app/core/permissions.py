"""
CyberGuard — Permission Engine (RBAC)

The User.role column (UserRole: superadmin/admin/analyst/viewer) has
existed since the initial schema but nothing ever read it — every
authenticated user could hit every endpoint regardless of role. This
module is what actually enforces it.

Design: permissions are a fixed set of "<resource>:<verb>" strings (not
stored anywhere — computed from role on every request), and each role
maps to a set of permissions it holds. This is deliberately simpler than
a fully dynamic/DB-backed permission system: there's no UI anywhere in
this codebase for assigning custom per-user grants, so a static mapping
is what actually matches what exists today. If/when custom roles or
per-user overrides become a real feature, ROLE_PERMISSIONS is the one
place that would grow into a DB-backed lookup — the require_permission()
call sites below would not need to change.

Usage, mirroring the require_plan() dependency factory already used for
plan-gating:

    @router.delete("/{scan_id}")
    async def delete_scan(
        scan_id: uuid.UUID,
        user: User = Depends(require_permission(Permission.SCAN_DELETE)),
        db: AsyncSession = Depends(get_db),
    ):
        ...
"""
from enum import Enum
from fastapi import Depends, HTTPException

from app.models.models import User, UserRole


class Permission(str, Enum):
    SCAN_CREATE       = "scan:create"
    SCAN_DELETE       = "scan:delete"
    SCAN_CANCEL       = "scan:cancel"
    ASSET_CREATE      = "asset:create"
    ASSET_DELETE      = "asset:delete"
    VULN_MANAGE       = "vuln:manage"        # triage, Jira push
    REPORT_DOWNLOAD   = "report:download"
    BILLING_MANAGE    = "billing:manage"     # checkout, integrations
    INTEGRATION_MANAGE = "integration:manage"
    USERS_MANAGE      = "users:manage"       # reserved: no user-management
                                              # endpoints exist yet in this
                                              # codebase, but ADMIN/SUPERADMIN
                                              # are granted it now so the
                                              # first such endpoint only
                                              # needs require_permission(),
                                              # not a ROLE_PERMISSIONS edit.
    APIKEY_MANAGE     = "apikey:manage"      # reserved: managing OTHER users'
                                              # keys (org-level oversight).
                                              # Creating/revoking your OWN
                                              # API key isn't gated by this —
                                              # that's already scoped by
                                              # APIKey.user_id == self and is
                                              # appropriate for any role.
    SETTINGS_MANAGE   = "settings:manage"


# VIEWER: read-only — can see scans/assets/vulns/reports but not create,
#   change, or delete anything. Matches the role's name.
# ANALYST: the working day-to-day role — runs scans, manages assets and
#   findings, but not billing or other users' access.
# ADMIN: everything ANALYST has, plus org-level management (billing,
#   integrations, API keys, future user management).
# SUPERADMIN: bypasses this mapping entirely (see has_permission below) —
#   not because it's granted every Permission explicitly, but because a
#   superadmin account is meant to never be locked out by a permission
#   this mapping simply hasn't been updated to include yet (e.g. right
#   after a new Permission is added to the enum above but ROLE_PERMISSIONS
#   hasn't caught up). ADMIN is listed explicitly and IS subject to gaps.
ROLE_PERMISSIONS: dict[UserRole, set[Permission]] = {
    UserRole.VIEWER: {
        Permission.REPORT_DOWNLOAD,
    },
    UserRole.ANALYST: {
        Permission.SCAN_CREATE,
        Permission.SCAN_DELETE,
        Permission.SCAN_CANCEL,
        Permission.ASSET_CREATE,
        Permission.ASSET_DELETE,
        Permission.VULN_MANAGE,
        Permission.REPORT_DOWNLOAD,
    },
    UserRole.ADMIN: {
        Permission.SCAN_CREATE,
        Permission.SCAN_DELETE,
        Permission.SCAN_CANCEL,
        Permission.ASSET_CREATE,
        Permission.ASSET_DELETE,
        Permission.VULN_MANAGE,
        Permission.REPORT_DOWNLOAD,
        Permission.BILLING_MANAGE,
        Permission.INTEGRATION_MANAGE,
        Permission.USERS_MANAGE,
        Permission.APIKEY_MANAGE,
        Permission.SETTINGS_MANAGE,
    },
}


def has_permission(user: User, permission: Permission) -> bool:
    if user.role == UserRole.SUPERADMIN:
        return True
    return permission in ROLE_PERMISSIONS.get(user.role, set())


def require_permission(permission: Permission):
    """Dependency factory for permission-gating a route, e.g.:
        user: User = Depends(require_permission(Permission.SCAN_DELETE))

    Composes with get_current_user (auth) rather than replacing it — a
    request still needs a valid session first; this adds the role check
    on top, the same relationship require_plan() has to it.

    get_current_user is imported here (not at module level) defensively:
    nothing in auth.py currently imports this module, so there's no
    active cycle today, but auth.py is the natural place a future
    admin-level endpoint (e.g. managing other users' API keys) would add
    a require_permission() call — and a top-level import here would
    silently create app.core.permissions <-> app.api.v1.auth circularity
    at that point. Deferring avoids that regardless of what auth.py does.
    """
    from app.api.v1.auth import get_current_user

    async def _check(user: User = Depends(get_current_user)) -> User:
        if not has_permission(user, permission):
            raise HTTPException(
                status_code=403,
                detail=f"Your role ({user.role.value}) doesn't have permission to do this.",
            )
        return user

    return _check
