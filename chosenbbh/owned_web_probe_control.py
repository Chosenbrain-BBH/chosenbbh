"""SSH operator controls for the private website fixture."""

import argparse
import json
import os
import time
import uuid

from sqlalchemy import select

from .dashboard import Dashboard
from .database import (authorized_targets, target_authorization_expiries,
    make_engine, owned_web_probe_jobs,
    owned_web_recheck_jobs, users)
from .owned_web_probe_jobs import OwnedWebProbeJobs


def _operator(engine, parser):
    identifier = os.environ.get("CHOSENBBH_OPERATOR_OWNER_ID", "").strip()
    try:
        identifier = str(uuid.UUID(identifier))
    except (TypeError, ValueError, AttributeError):
        parser.error("CHOSENBBH_OPERATOR_OWNER_ID must name the active owner")
    with engine.connect() as conn:
        row = conn.execute(select(users.c.id, users.c.role).where(
            users.c.id == identifier,
            users.c.role == "owner",
            users.c.active.is_(True))).mappings().first()
    if row is None:
        parser.error("configured operator owner is unavailable")
    return {"id": row["id"], "role": row["role"]}


def _target(engine, actor, parser):
    identifier = os.environ.get("CHOSENBBH_AUTHORIZED_TARGET_ID", "").strip()
    try:
        identifier = str(uuid.UUID(identifier))
    except (TypeError, ValueError, AttributeError):
        parser.error("CHOSENBBH_AUTHORIZED_TARGET_ID must name an active target")
    with engine.connect() as conn:
        row = conn.execute(select(authorized_targets).join(
            target_authorization_expiries,
            target_authorization_expiries.c.target_id == authorized_targets.c.id).where(
            authorized_targets.c.id == identifier,
            authorized_targets.c.owner_id == actor["id"],
            authorized_targets.c.active.is_(True),
            authorized_targets.c.execution_supported.is_(True),
            authorized_targets.c.authorization_state == "owner_attested",
            target_authorization_expiries.c.expires_at > int(time.time()),
        )).mappings().first()
    if row is None:
        parser.error("configured authorized target is unavailable")
    return row


def main():
    parser = argparse.ArgumentParser(description="Control the configured private web probe over SSH")
    parser.add_argument("action", choices=("start", "status", "report", "dashboard"))
    parser.add_argument("job_id", nargs="?")
    args = parser.parse_args()
    if args.action == "report" and not args.job_id:
        parser.error("report requires a job ID")
    url = os.environ.get("CHOSENBBH_DATABASE_URL")
    if not url:
        parser.error("database is not configured")
    engine = make_engine(url)
    try:
        actor = _operator(engine, parser)
        target = _target(engine, actor, parser)
        origin = target["origin"]
        if args.action == "start":
            print(OwnedWebProbeJobs(engine).enqueue(actor, target["id"]))
        elif args.action == "status":
            with engine.connect() as conn:
                rows = conn.execute(select(owned_web_probe_jobs).where(
                    owned_web_probe_jobs.c.owner_id == actor["id"],
                    owned_web_probe_jobs.c.origin == origin).order_by(
                    owned_web_probe_jobs.c.created_at.desc(),
                    owned_web_probe_jobs.c.id.desc()).limit(10)).mappings().all()
                proof = {row["scan_job_id"]: row["state"] for row in conn.execute(
                    select(owned_web_recheck_jobs.c.scan_job_id,
                           owned_web_recheck_jobs.c.state)).mappings()}
            print(json.dumps([{"id": row["id"], "state": row["state"],
                    "attempts": row["attempts"], "findings": len((row["result"] or {}).get("findings", [])),
                    "tools": [item.get("tool") for item in (row["result"] or {}).get("tool_results", [])
                              if type(item) is dict and type(item.get("tool")) is str],
                    "recheck": proof.get(row["id"], "not_queued"),
                    "error": row["error_code"]} for row in rows], indent=2))
        elif args.action == "report":
            with engine.connect() as conn:
                row = conn.execute(select(owned_web_probe_jobs).where(
                    owned_web_probe_jobs.c.id == args.job_id,
                    owned_web_probe_jobs.c.owner_id == actor["id"],
                    owned_web_probe_jobs.c.origin == origin)).mappings().first()
                if not row:
                    parser.error("job not found for this authorized target")
                proof = conn.execute(select(owned_web_recheck_jobs).where(
                    owned_web_recheck_jobs.c.scan_job_id == args.job_id)).mappings().first()
            print(json.dumps({"id": row["id"], "state": row["state"],
                    "result": row["result"], "recheck": ({"state": proof["state"],
                    "result": proof["result"], "error": proof["error_code"]} if proof else None),
                    "error": row["error_code"]}, indent=2))
        else:
            snapshot = Dashboard(engine).snapshot(actor)
            print(json.dumps({
                "profile": snapshot["version"],
                "observed_at": snapshot["observed_at"],
                "scope": snapshot["scope"],
                "owned_web_probe": snapshot["owned_web_probe"],
            }, indent=2, default=str))
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
