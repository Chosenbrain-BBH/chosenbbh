"""Invitation-derived team membership and least-privilege workspace views."""

from __future__ import annotations

import time

from sqlalchemy import exists, func, or_, select, insert

from .accounts import AccessDenied
from .activity import snapshot as activity_snapshot
from .database import (invitation_revocations, invitations,
    owned_web_probe_jobs as jobs, owned_web_recheck_jobs as rechecks, users,
    team_memberships)
from .database import (source_security_jobs as source_jobs,
    source_security_recheck_jobs as source_rechecks)


def team_owner_id(conn, actor: dict) -> str:
    if (not isinstance(actor, dict) or type(actor.get("id")) is not str
            or actor.get("role") not in {"owner", "researcher", "reviewer"}):
        raise AccessDenied("Active team account required")
    account = conn.execute(select(users).where(
        users.c.id == actor["id"], users.c.role == actor["role"],
        users.c.active.is_(True)).with_for_update(read=True)).mappings().first()
    if account is None:
        raise AccessDenied("Active team account required")
    if account["role"] == "owner":
        return account["id"]
    owner = users.alias("team_owner")
    membership = conn.execute(select(team_memberships.c.owner_id).join(
        owner, owner.c.id == team_memberships.c.owner_id).where(
        team_memberships.c.user_id == account['id'],
        team_memberships.c.active.is_(True),
        owner.c.role == 'owner', owner.c.active.is_(True)
        ).with_for_update(read=True)).scalar_one_or_none()
    if membership is None:
        raise AccessDenied("Active team membership unavailable")
    return membership


def active_team_owner_condition(actor: dict, owner_id_column):
    """Bind a protected row to the requester's live account and membership."""
    if (not isinstance(actor, dict) or type(actor.get("id")) is not str
            or actor.get("role") not in {"owner", "researcher", "reviewer"}):
        raise AccessDenied("Active team account required")
    account = users.alias("requesting_team_account")
    if actor["role"] == "owner":
        return exists(select(account.c.id).where(
            account.c.id == actor["id"], account.c.role == "owner",
            account.c.active.is_(True), owner_id_column == actor["id"]))
    membership = team_memberships.alias("requesting_team_membership")
    owner = users.alias("requesting_team_owner")
    return exists(select(membership.c.user_id).select_from(
        membership.join(account, account.c.id == membership.c.user_id).join(
            owner, owner.c.id == membership.c.owner_id)).where(
        membership.c.user_id == actor["id"],
        membership.c.active.is_(True),
        account.c.role == actor["role"], account.c.active.is_(True),
        owner.c.role == "owner", owner.c.active.is_(True),
        owner_id_column == membership.c.owner_id))


def active_team_resource_condition(actor: dict, resource_owner_column):
    """Authorize a team-owned or active teammate-owned resource atomically."""
    if (not isinstance(actor, dict) or type(actor.get("id")) is not str
            or actor.get("role") not in {"owner", "researcher", "reviewer"}):
        raise AccessDenied("Active team account required")
    account = users.alias("resource_requesting_account")
    resource_membership = team_memberships.alias("resource_owner_membership")
    resource_account = users.alias("resource_owner_account")

    def same_team(team_owner_column):
        return or_(resource_owner_column == team_owner_column,
            exists(select(resource_membership.c.user_id).select_from(
                resource_membership.join(resource_account,
                    resource_account.c.id == resource_membership.c.user_id)).where(
                resource_membership.c.user_id == resource_owner_column,
                resource_membership.c.owner_id == team_owner_column,
                resource_membership.c.active.is_(True),
                resource_account.c.active.is_(True))))

    if actor["role"] == "owner":
        return exists(select(account.c.id).where(
            account.c.id == actor["id"], account.c.role == "owner",
            account.c.active.is_(True), same_team(actor["id"])))
    membership = team_memberships.alias("resource_requesting_membership")
    owner = users.alias("resource_requesting_team_owner")
    return exists(select(membership.c.user_id).select_from(
        membership.join(account, account.c.id == membership.c.user_id).join(
            owner, owner.c.id == membership.c.owner_id)).where(
        membership.c.user_id == actor["id"],
        membership.c.active.is_(True),
        account.c.role == actor["role"], account.c.active.is_(True),
        owner.c.role == "owner", owner.c.active.is_(True),
        same_team(membership.c.owner_id)))


def backfill_memberships(conn) -> None:
    """Bind an unambiguous legacy accepted invitation to its exact account."""
    existing = set(conn.execute(select(team_memberships.c.user_id)).scalars())
    accounts = conn.execute(select(users).where(
        users.c.role.in_(['researcher', 'reviewer']))).mappings().all()
    for account in accounts:
        if account['id'] in existing:
            continue
        matches = conn.execute(select(invitations).where(
            invitations.c.email == account['email'],
            invitations.c.role == account['role'],
            invitations.c.consumed.is_(True),
            ~select(invitation_revocations.c.digest).where(
                invitation_revocations.c.digest == invitations.c.digest).exists()
        ).limit(2)).mappings().all()
        if len(matches) == 1:
            row = matches[0]
            conn.execute(insert(team_memberships).values(
                user_id=account['id'], owner_id=row['created_by'],
                invitation_digest=row['digest'], active=bool(account['active']),
                created_at=int(time.time()),
                revoked_at=None if account['active'] else int(time.time())))


def require_team_owner(conn, actor: dict) -> str:
    owner = team_owner_id(conn, actor)
    if actor.get("role") != "owner" or actor.get("id") != owner:
        raise AccessDenied("Team owner required")
    return owner


class Teams:
    def __init__(self, engine):
        self.engine = engine

    def summary(self, actor: dict) -> dict:
        now = int(time.time())
        with self.engine.connect() as conn:
            owner_id = team_owner_id(conn, actor)
            owner = conn.execute(select(users.c.id, users.c.email,
                users.c.role, users.c.active).where(
                users.c.id == owner_id)).mappings().one()
            invite_rows = conn.execute(select(invitations,
                invitation_revocations.c.revoked_at).outerjoin(
                invitation_revocations,
                invitations.c.digest == invitation_revocations.c.digest).where(
                invitations.c.created_by == owner_id)
                .order_by(invitations.c.expires_at.desc(), invitations.c.digest)
                .limit(200)).mappings().all()
            accounts = {row['invitation_digest']: dict(row) for row in conn.execute(
                select(team_memberships.c.invitation_digest, users.c.id,
                    users.c.email, users.c.role, users.c.active,
                    team_memberships.c.active.label('membership_active')).join(
                        users, users.c.id == team_memberships.c.user_id).where(
                        team_memberships.c.owner_id == owner_id)
                ).mappings()}
        members = [dict(owner, membership="owner")]
        invitations_view = []
        for row in invite_rows:
            account = accounts.get(row['digest'])
            accepted = (row["consumed"] and account is not None
                        and account["role"] == row["role"]
                        and account['active'] and account['membership_active'])
            status = ("revoked" if row["revoked_at"] is not None else "accepted" if accepted
                      else "expired"
                      if row["expires_at"] <= now else "pending")
            if accepted and not any(item["id"] == account["id"] for item in members):
                members.append(dict(account, membership=row["role"]))
            if actor["id"] == owner_id:
                invitations_view.append({
                    "id": row["digest"], "email": row["email"],
                    "role": row["role"], "expires_at": row["expires_at"],
                    "status": status, "revoked_at": row["revoked_at"],
                })
        return {"owner_id": owner_id, "can_manage": actor["id"] == owner_id,
                "members": members, "invitations": invitations_view}

    def workspace(self, actor: dict) -> dict:
        with self.engine.connect() as conn:
            owner_id = team_owner_id(conn, actor)
            scan_counts = {state: count for state, count in conn.execute(
                select(jobs.c.state, func.count()).where(
                    jobs.c.owner_id == owner_id).group_by(jobs.c.state))}
            proof_counts = {state: count for state, count in conn.execute(
                select(rechecks.c.state, func.count()).select_from(
                    rechecks.join(jobs, rechecks.c.scan_job_id == jobs.c.id)).where(
                    jobs.c.owner_id == owner_id).group_by(rechecks.c.state))}
            source_counts = {state: count for state, count in conn.execute(
                select(source_jobs.c.state, func.count()).where(
                    source_jobs.c.owner_id == owner_id).group_by(
                    source_jobs.c.state))}
            source_proof_counts = {state: count for state, count in conn.execute(
                select(source_rechecks.c.state, func.count()).select_from(
                    source_rechecks.join(source_jobs,
                        source_rechecks.c.scan_job_id == source_jobs.c.id)).where(
                    source_jobs.c.owner_id == owner_id).group_by(
                    source_rechecks.c.state))}
            latest = conn.execute(select(jobs).where(
                jobs.c.owner_id == owner_id).order_by(
                jobs.c.created_at.desc(), jobs.c.id.desc()).limit(1)
            ).mappings().first()
            activity = activity_snapshot(conn, int(time.time()))
        findings = 0
        if latest and isinstance(latest["result"], dict):
            values = latest["result"].get("findings")
            findings = len(values) if isinstance(values, list) else 0
        latest_view = ({"id": latest["id"], "state": latest["state"],
                        "created_at": latest["created_at"],
                        "finished_at": latest["finished_at"], "tools": []}
                       if latest else None)
        return {"active_investigations": scan_counts.get("running", 0),
                "suspected_findings": findings,
                "owned_web_probe": {"jobs": scan_counts, "rechecks": proof_counts,
                    "latest": latest_view,
                    "worker": activity["processes"]["owned_web_probe_worker"],
                    "recheck_worker": activity["processes"]["owned_web_recheck_worker"]},
                "source_security": {"jobs": source_counts,
                    "rechecks": source_proof_counts,
                    "worker": activity["processes"]["source_security_worker"],
                    "recheck_worker": activity["processes"]["source_security_recheck_worker"]},
                "health": {"process_activity": activity},
                "scope": "invitation_bound_team_owned_web_workspace"}
