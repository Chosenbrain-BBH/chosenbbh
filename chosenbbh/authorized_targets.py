"""Durable owner-scoped targets with explicit authorization state."""

from __future__ import annotations

from ipaddress import ip_address, ip_network
import time
from urllib.parse import urlsplit
import uuid

from sqlalchemy import insert, select, update
from sqlalchemy.exc import IntegrityError

from .accounts import AccessDenied
from .database import (authorized_targets as targets,
    target_authorization_expiries as expiries,
    owned_web_probe_schedules as schedules, users,
    owned_web_probe_jobs as probe_jobs,
    owned_web_recheck_jobs as recheck_jobs)
from .team_notifications import record as notify_team
from .teams import team_owner_id


_EXECUTABLE_PRIVATE_NETWORKS = tuple(ip_network(value) for value in (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
))
AUTHORIZATION_TTL_SECONDS = 30 * 86400


def _executable_private_address(address) -> bool:
    if address.is_loopback:
        return True
    return any(address.version == network.version and address in network
               for network in _EXECUTABLE_PRIVATE_NETWORKS)


def _private_origin(value: str) -> str:
    """Return a canonical private origin or reject public/arbitrary targets."""
    if not isinstance(value, str) or not 1 <= len(value) <= 2048:
        raise ValueError("A private target origin is required")
    parsed = urlsplit(value.strip())
    if (parsed.scheme not in {"http", "https"} or not parsed.hostname
            or parsed.username is not None or parsed.password is not None
            or parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
        raise ValueError("Use an exact HTTP or HTTPS origin without a path")
    if parsed.hostname.lower() == "localhost":
        host_is_private = True
    else:
        try:
            address = ip_address(parsed.hostname)
        except ValueError as error:
            raise ValueError(
                "Private targets must use localhost or a private IP address"
            ) from error
        host_is_private = _executable_private_address(address)
    if not host_is_private:
        raise ValueError(
            "Public targets require a verified bug-bounty scope connection"
        )
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("Target port is invalid") from error
    if port == 0:
        raise ValueError("Target port must be between 1 and 65535")
    host = parsed.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    return f"{parsed.scheme.lower()}://{host}{':' + str(port) if port is not None else ''}"


def backfill_expiries(conn) -> None:
    """Expire legacy grants from their original creation time; never extend them."""
    existing = select(expiries.c.target_id)
    rows = conn.execute(select(targets.c.id, targets.c.owner_id,
        targets.c.created_at).where(~targets.c.id.in_(existing))).mappings().all()
    if rows:
        conn.execute(insert(expiries), [{
            "target_id": row["id"],
            "expires_at": row["created_at"] + AUTHORIZATION_TTL_SECONDS,
            "renewed_at": row["created_at"],
            "renewed_by": row["owner_id"],
        } for row in rows])


class AuthorizedTargets:
    def __init__(self, engine):
        self.engine = engine

    @staticmethod
    def _owner(conn, actor):
        if (not isinstance(actor, dict) or type(actor.get("id")) is not str
                or actor.get("role") != "owner"
                or not conn.execute(select(users.c.id).where(
                    users.c.id == actor["id"], users.c.role == "owner",
                    users.c.active.is_(True))).first()):
            raise AccessDenied("Active owner required")

    def create_private(self, actor: dict, *, label: str, origin: str,
                       authorization_reference: str) -> dict:
        if not isinstance(label, str) or not 1 <= len(label.strip()) <= 120:
            raise ValueError("Target label must contain 1 to 120 characters")
        if (not isinstance(authorization_reference, str)
                or not 1 <= len(authorization_reference.strip()) <= 2048):
            raise ValueError("Record why you are authorized to test this target")
        canonical = _private_origin(origin)
        identifier = str(uuid.uuid4())
        now = int(time.time())
        try:
            with self.engine.begin() as conn:
                self._owner(conn, actor)
                conn.execute(insert(targets).values(
                    id=identifier, owner_id=actor["id"], kind="owned_private",
                    label=label.strip(), origin=canonical,
                    authorization_reference=authorization_reference.strip(),
                    authorization_state="owner_attested",
                    execution_supported=True, active=True, created_at=now,
                    revoked_at=None))
                conn.execute(insert(expiries).values(
                    target_id=identifier,
                    expires_at=now + AUTHORIZATION_TTL_SECONDS,
                    renewed_at=now, renewed_by=actor["id"]))
                notify_team(conn, actor["id"], kind="target_authorized",
                    title="Owned target authorized",
                    body=f"{label.strip()} is available for bounded private checks.",
                    reference=identifier)
        except IntegrityError as error:
            raise ValueError("That target origin is already registered") from error
        return self.get(actor, identifier)

    def list(self, actor: dict) -> list[dict]:
        with self.engine.connect() as conn:
            owner_id = team_owner_id(conn, actor)
            rows = conn.execute(select(targets, expiries.c.expires_at,
                expiries.c.renewed_at).join(
                expiries, expiries.c.target_id == targets.c.id).where(
                targets.c.owner_id == owner_id)
                .order_by(targets.c.created_at.desc(), targets.c.id.desc())
            ).mappings().all()
        return [self._public(row) for row in rows]

    def get(self, actor: dict, identifier: str) -> dict:
        with self.engine.connect() as conn:
            owner_id = team_owner_id(conn, actor)
            row = conn.execute(select(targets, expiries.c.expires_at,
                expiries.c.renewed_at).join(
                expiries, expiries.c.target_id == targets.c.id).where(
                targets.c.id == identifier,
                targets.c.owner_id == owner_id)).mappings().first()
        if row is None:
            raise AccessDenied("Authorized target unavailable")
        return self._public(row)

    def renew(self, actor: dict, identifier: str) -> dict:
        now = int(time.time())
        with self.engine.begin() as conn:
            self._owner(conn, actor)
            target = conn.execute(select(targets.c.id).where(
                targets.c.id == identifier,
                targets.c.owner_id == actor["id"],
                targets.c.active.is_(True),
                targets.c.authorization_state == "owner_attested"
            ).with_for_update()).first()
            if target is None:
                raise AccessDenied("Active authorized target unavailable")
            changed = conn.execute(update(expiries).where(
                expiries.c.target_id == identifier).values(
                expires_at=now + AUTHORIZATION_TTL_SECONDS,
                renewed_at=now, renewed_by=actor["id"])).rowcount
            if changed != 1:
                raise AccessDenied("Target authorization expiry unavailable")
            notify_team(conn, actor["id"], kind="target_authorization_renewed",
                title="Target authorization renewed",
                body="Owned-target authorization is active for another 30 days.",
                reference=identifier)
        return self.get(actor, identifier)

    def revoke(self, actor: dict, identifier: str) -> None:
        with self.engine.begin() as conn:
            self._owner(conn, actor)
            target = conn.execute(select(targets.c.origin).where(
                targets.c.id == identifier,
                targets.c.owner_id == actor['id'],
                targets.c.active.is_(True))).mappings().first()
            if target is None:
                raise AccessDenied("Active authorized target unavailable")
            now = int(time.time())
            changed = conn.execute(update(targets).where(
                targets.c.id == identifier,
                targets.c.owner_id == actor["id"],
                targets.c.active.is_(True)).values(
                    active=False, authorization_state="revoked",
                    revoked_at=now)).rowcount
            if changed == 1:
                conn.execute(update(schedules).where(
                    schedules.c.owner_id == actor["id"],
                    schedules.c.target_id == identifier,
                    schedules.c.enabled.is_(True)).values(enabled=False))
                matching_probes = select(probe_jobs.c.id).where(
                    probe_jobs.c.owner_id == actor['id'],
                    probe_jobs.c.origin == target['origin'])
                conn.execute(update(recheck_jobs).where(
                    recheck_jobs.c.scan_job_id.in_(matching_probes),
                    recheck_jobs.c.state.in_(['queued', 'running'])).values(
                        state='cancelled', finished_at=now,
                        lease_token=None, lease_until=None,
                        error_code='authorization_revoked'))
                conn.execute(update(probe_jobs).where(
                    probe_jobs.c.owner_id == actor['id'],
                    probe_jobs.c.origin == target['origin'],
                    probe_jobs.c.state.in_(['queued', 'running'])).values(
                        state='cancelled', finished_at=now,
                        lease_token=None, lease_until=None,
                        error_code='authorization_revoked'))
                notify_team(conn, actor["id"], kind="target_revoked",
                    title="Target authorization revoked",
                    body="Testing and scheduled monitoring are disabled for this target.",
                    reference=identifier)
        if changed != 1:
            raise AccessDenied("Active authorized target unavailable")

    @staticmethod
    def _public(row) -> dict:
        return {key: row[key] for key in (
            "id", "kind", "label", "origin", "authorization_reference",
            "authorization_state", "execution_supported", "active",
            "created_at", "revoked_at", "expires_at", "renewed_at")}
