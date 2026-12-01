"""Durable, in-app operational notifications visible to an invited team."""

from __future__ import annotations

import re
import time
import uuid

from sqlalchemy import and_, select

from .accounts import AccessDenied
from .database import (team_notification_reads as reads,
    team_notifications as notifications)
from .persistence import conflict_insert
from .teams import team_owner_id


def record(conn, owner_id: str, *, kind: str, title: str, body: str,
           reference: str) -> str:
    if (type(owner_id) is not str or type(kind) is not str
            or re.fullmatch(r"[a-z][a-z0-9_]{0,63}", kind) is None
            or type(title) is not str or not 1 <= len(title) <= 160
            or type(body) is not str or not 1 <= len(body) <= 1000
            or type(reference) is not str or not 1 <= len(reference) <= 200):
        raise ValueError("Bounded team notification required")
    identifier = str(uuid.uuid4())
    created = conn.execute(conflict_insert(conn, notifications).values(
        id=identifier, owner_id=owner_id, kind=kind, title=title,
        body=body, reference=reference, created_at=int(time.time()))
        .on_conflict_do_nothing(index_elements=[
            notifications.c.owner_id, notifications.c.kind,
            notifications.c.reference])
        .returning(notifications.c.id)).scalar_one_or_none()
    if created is not None:
        return created
    return conn.execute(select(notifications.c.id).where(
        notifications.c.owner_id == owner_id,
        notifications.c.kind == kind,
        notifications.c.reference == reference)).scalar_one()


class TeamNotifications:
    def __init__(self, engine):
        self.engine = engine

    def list(self, actor: dict, limit: int = 100) -> dict:
        if type(limit) is not int or not 1 <= limit <= 200:
            raise ValueError("Notification limit is invalid")
        with self.engine.connect() as conn:
            owner_id = team_owner_id(conn, actor)
            rows = conn.execute(select(notifications,
                reads.c.read_at).outerjoin(reads, and_(
                    reads.c.notification_id == notifications.c.id,
                    reads.c.user_id == actor["id"])).where(
                    notifications.c.owner_id == owner_id)
                .order_by(notifications.c.created_at.desc(),
                          notifications.c.id.desc()).limit(limit)).mappings().all()
        items = [{"id": row["id"], "kind": row["kind"],
                  "title": row["title"], "body": row["body"],
                  "reference": row["reference"],
                  "created_at": row["created_at"],
                  "read": row["read_at"] is not None} for row in rows]
        return {"items": items,
                "unread": sum(1 for item in items if not item["read"])}

    def mark_read(self, actor: dict, identifier: str) -> None:
        with self.engine.begin() as conn:
            owner_id = team_owner_id(conn, actor)
            exists = conn.execute(select(notifications.c.id).where(
                notifications.c.id == identifier,
                notifications.c.owner_id == owner_id)).first()
            if exists is None:
                raise AccessDenied("Team notification unavailable")
            conn.execute(conflict_insert(conn, reads).values(
                notification_id=identifier, user_id=actor["id"],
                read_at=int(time.time())).on_conflict_do_nothing(
                    index_elements=[reads.c.notification_id, reads.c.user_id]))
