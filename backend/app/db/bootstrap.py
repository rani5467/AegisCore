"""Idempotent tenant bootstrap helpers for fresh installs and admin seeding."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.db import models


def ensure_default_admin_tenant(
    db: Session,
    user: models.User | None,
    *,
    force: bool = False,
) -> bool:
    """Provision the default org/workspace and memberships for a bootstrap admin.

    By default, runs only when the admin has zero OrganizationMembership rows so
    custom multi-tenant admins are never altered. Returns True if any database
    changes were committed.
    """
    if user is None:
        return False

    has_org_membership = (
        db.query(models.OrganizationMembership)
        .filter(models.OrganizationMembership.user_id == user.id)
        .first()
        is not None
    )
    if has_org_membership and not force:
        return False

    changed = False

    org = (
        db.query(models.Organization)
        .filter(models.Organization.id == models.LEGACY_ORG_ID)
        .first()
    )
    if org is None:
        org = (
            db.query(models.Organization)
            .filter(models.Organization.slug == "default")
            .first()
        )
    if org is None:
        org = models.Organization(
            id=models.LEGACY_ORG_ID,
            slug="default",
            name="Default Organization",
            status="active",
            plan="enterprise",
            max_workspaces=10,
            max_users=50,
            features={},
        )
        db.add(org)
        db.flush()
        changed = True

    ws = (
        db.query(models.Workspace)
        .filter(models.Workspace.id == models.LEGACY_WS_ID)
        .first()
    )
    if ws is None:
        ws = (
            db.query(models.Workspace)
            .filter(
                models.Workspace.organization_id == org.id,
                models.Workspace.slug == "default",
            )
            .first()
        )
    if ws is None:
        ws = models.Workspace(
            id=models.LEGACY_WS_ID,
            organization_id=org.id,
            slug="default",
            name="Default Workspace",
            description="Default operational workspace",
            environment="production",
            target_whitelist=[],
        )
        db.add(ws)
        db.flush()
        changed = True

    org_member = (
        db.query(models.OrganizationMembership)
        .filter(
            models.OrganizationMembership.user_id == user.id,
            models.OrganizationMembership.organization_id == org.id,
        )
        .first()
    )
    if org_member is None:
        org_member = models.OrganizationMembership(
            user_id=user.id,
            organization_id=org.id,
            role="owner",
            status="active",
        )
        db.add(org_member)
        changed = True
    elif org_member.status != "active":
        org_member.status = "active"
        changed = True

    ws_member = (
        db.query(models.WorkspaceMembership)
        .filter(
            models.WorkspaceMembership.user_id == user.id,
            models.WorkspaceMembership.workspace_id == ws.id,
        )
        .first()
    )
    if ws_member is None:
        ws_member = models.WorkspaceMembership(
            user_id=user.id,
            workspace_id=ws.id,
            role="lead",
        )
        db.add(ws_member)
        changed = True

    if not user.default_org_id:
        user.default_org_id = org.id
        changed = True
    if not user.default_ws_id:
        user.default_ws_id = ws.id
        changed = True

    if changed:
        db.commit()
    return changed
