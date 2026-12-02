"""Owner-facing connection state assembled from setup actions and read receipts."""

from __future__ import annotations

from sqlalchemy import select

from .accounts import AccessDenied
from .database import records, users
from .platform_setup import PLATFORMS
from .platform_summary import summary as receipt_summary
from .teams import team_owner_id


def summary(engine, actor: dict) -> dict:
    with engine.connect() as conn:
        owner_id = team_owner_id(conn, actor)
        rows = conn.execute(select(records).where(
            records.c.owner_id == owner_id, records.c.kind == "action",
            records.c.program_id.in_(["platform-setup:" + name
                                     for name in PLATFORMS]))).mappings().all()
        # Keep the requester's live team locks until the delegated owner-view
        # receipt projection has also finished.
        setups = {}
        for row in rows:
            payload = row["payload"]
            if (not isinstance(payload, dict)
                    or payload.get("action_type") != "platform_setup"
                    or payload.get("platform") not in PLATFORMS
                    or payload.get("status") not in {"open", "deferred"}
                    or row["program_id"] != "platform-setup:" + payload["platform"]):
                continue
            setups[payload["platform"]] = {
                "id": row["id"], "status": payload["status"],
                "title": payload.get("title"),
                "required_action": payload.get("required_action"),
                "activation_performed": False,
            }
        receipt = receipt_summary(engine, {"id": owner_id, "role": "owner"})
        platforms = []
        for item in receipt["platforms"]:
            setup = setups.get(item["platform"])
            historical_read = any(reader["state"] == "read_recorded"
                                  for reader in item["readers"])
            state = ("setup_open" if setup and setup["status"] == "open"
                     else "setup_deferred" if setup else
                     "historical_read_only" if historical_read else
                     "not_connected")
            platforms.append({**item, "setup": setup, "connection_state": state,
                              "can_start_testing": False})
        return {"version": 1, "platforms": platforms,
                "observed_at": receipt["observed_at"],
                "basis": "setup_state_and_stored_read_receipts_not_current_entitlement"}
