"""Join scanner submissions to retained HackerOne state and award observations.

This is a read-only projection over existing owner-approved platform reads.
It does not poll HackerOne, create new read grants, infer a payment from an
award, or mark a bounty as received. Account-level payout rows stay explicitly
unallocated to an individual scanner report.

Each source now has an explicit read status so an unavailable API snapshot is
not presented like a successful read with no matching report or payment.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any

from .scanner_submission_approval_store import (
    OfflineScannerSubmissionApprovalStore,
    ScannerSubmissionApprovalHeld,
)


_SHA = re.compile(r"[0-9a-f]{64}\Z")
_MAX_FINANCIAL_SNAPSHOTS = 100
_MAX_FINANCIAL_OBJECTS = 10_000


class ScannerHackerOneOutcomeHeld(ValueError):
    """A submitted report or retained platform observation is not trustworthy."""


class ScannerHackerOneOutcomeReader:
    """Project local delivery receipts with current, retained platform reads.

    The platform and finance readers enforce their own owner, consent, expiry,
    and receipt checks. This class only joins exact HackerOne report/program
    identities and preserves the distinction between platform observations,
    bounty awards, and payments actually received.
    """

    def __init__(self, engine, approval_store: OfflineScannerSubmissionApprovalStore,
                 *, report_reader: Any = None, financial_reader: Any = None):
        if type(approval_store) is not OfflineScannerSubmissionApprovalStore:
            raise ScannerHackerOneOutcomeHeld(
                "Authenticated scanner submission store required")
        if report_reader is None:
            from .platform_reports import PlatformReports
            report_reader = PlatformReports(engine)
        if financial_reader is None:
            from .financial_observations import FinancialObservations
            financial_reader = FinancialObservations(engine)
        if (not callable(getattr(report_reader, "history", None))
                or not callable(getattr(financial_reader, "history", None))
                or not callable(getattr(financial_reader, "detail", None))):
            raise ScannerHackerOneOutcomeHeld(
                "Owner-approved report and financial readers required")
        self.engine = engine
        self.approval_store = approval_store
        self.report_reader = report_reader
        self.financial_reader = financial_reader

    def read(self, actor: dict, approval_id: str, *,
             now: datetime | None = None) -> dict:
        if (type(actor) is not dict or actor.get("role") != "owner"
                or type(actor.get("id")) is not str):
            raise ScannerHackerOneOutcomeHeld("Authenticated report owner required")
        current = datetime.now(timezone.utc) if now is None else now
        if (type(current) is not datetime or current.tzinfo is None
                or current.utcoffset() is None
                or current.utcoffset().total_seconds() != 0):
            raise ScannerHackerOneOutcomeHeld("Current UTC time required")
        try:
            status = self.approval_store.delivery_status(
                approval_id, owner_id=actor["id"], now=current)
        except ScannerSubmissionApprovalHeld as exc:
            raise ScannerHackerOneOutcomeHeld(
                "Owned scanner delivery status is unavailable") from exc
        result = {**status,
            "profile": "scanner_hackerone_outcome_v1",
            "outcome_tracking_status": "delivery_not_acknowledged",
            "report_state_read_status": "not_attempted",
            "earnings_read_status": "not_attempted",
            "payout_read_status": "not_attempted",
            "current_platform_state": None,
            "current_platform_state_observed": False,
            "platform_bounty_awards": [],
            "platform_bounty_award_observed": False,
            "account_payout_observations": [],
            "account_payout_observation_available": False,
            "payouts_allocated_to_report": False,
            "payment_received_verified": False,
            "account_identity_verified": False,
        }
        if (status.get("state") != "acknowledged"
                or status.get("platform_acknowledgement_verified") is not True):
            return result
        result["outcome_tracking_status"] = "awaiting_current_reads"
        result["report_state_read_status"] = "unavailable"
        result["earnings_read_status"] = "unavailable"
        result["payout_read_status"] = "unavailable"

        report_id = status.get("platform_report_id")
        program_id = status.get("platform_program_id")
        acknowledged_at = status.get("acknowledgement_recorded_at")
        if (type(report_id) is not str or not report_id.isdigit()
                or type(program_id) is not str or not program_id.isdigit()
                or type(acknowledged_at) is not int):
            raise ScannerHackerOneOutcomeHeld(
                "Acknowledged HackerOne report binding is incomplete")

        report_matches = []
        report_read_failed = False
        try:
            observations = self.report_reader.history(
                actor, 200, platform="hackerone")
        except Exception:
            observations = ()
            report_read_failed = True
        if report_read_failed or type(observations) not in (list, tuple):
            observations = ()
            result["report_state_read_status"] = "unavailable"
        else:
            result["report_state_read_status"] = "no_current_observation"
        for observation in observations:
            if type(observation) is not dict:
                continue
            payload = observation.get("payload")
            report = payload.get("report") if type(payload) is dict else None
            if (type(report) is not dict
                    or report.get("platform_id") != report_id
                    or report.get("program_platform_id") != program_id
                    or payload.get("source_authenticity_verified") is not True
                    or payload.get("reporter_matches_reviewed_account") is not True
                    or type(observation.get("recorded_at")) is not int
                    or observation["recorded_at"] < acknowledged_at
                    or type(observation.get("expires_at")) is not int
                    or observation["expires_at"] <= int(current.timestamp())):
                continue
            context = observation.get("reported_state_context")
            if (type(context) is not dict
                    or context.get("basis") !=
                       "retained_platform_state_not_independent_finding_validation"
                    or context.get("reported_state") != report.get("state")):
                continue
            report_matches.append((observation["recorded_at"], observation))
        if report_matches:
            observed_at, observation = max(report_matches,
                key=lambda item: (item[0], str(item[1].get("request_id", ""))))
            result["current_platform_state"] = {
                "state": observation["payload"]["report"]["state"],
                "context": observation["reported_state_context"],
                "observed_at": observed_at,
                "observation_sha256": observation["payload_sha256"],
                "basis": "latest_current_owner-approved_HackerOne_read_after_acknowledgement",
            }
            result["current_platform_state_observed"] = True
            result["report_state_read_status"] = "observed"

        finance_read_failed = False
        try:
            summaries = self.financial_reader.history(actor,
                _MAX_FINANCIAL_SNAPSHOTS)
        except Exception:
            summaries = ()
            finance_read_failed = True
        if finance_read_failed or type(summaries) not in (list, tuple):
            summaries = ()
            result["earnings_read_status"] = "unavailable"
            result["payout_read_status"] = "unavailable"
        else:
            result["earnings_read_status"] = "no_current_snapshot"
            result["payout_read_status"] = "no_current_snapshot"
        current_snapshots = [row for row in summaries
            if type(row) is dict
            and row.get("resource") in {"earnings", "payouts"}
            and row.get("transport_receipts_verified") is True
            and row.get("platform_account_identity_verified") is False
            # A fully paginated retained collection is not proof that the
            # platform supplied the owner's entire account history. The
            # financial source contract currently records this as False.
            and row.get("account_history_complete_verified") is False
            and row.get("pagination_exhausted") is True
            and type(row.get("recorded_at")) is int
            and row["recorded_at"] >= acknowledged_at
            and type(row.get("expires_at")) is int
            and row["expires_at"] > int(current.timestamp())
            and type(row.get("object_count")) is int
            and 0 <= row["object_count"] <= _MAX_FINANCIAL_OBJECTS
            and type(row.get("run_id")) is str]

        latest_by_resource = {}
        for resource in ("earnings", "payouts"):
            candidates = [row for row in current_snapshots
                         if row["resource"] == resource]
            if candidates:
                latest_by_resource[resource] = max(candidates,
                    key=lambda row: (row["recorded_at"], row["run_id"]))

        for resource, summary in latest_by_resource.items():
            status_key = ("earnings_read_status" if resource == "earnings"
                          else "payout_read_status")
            rows = self._snapshot_objects(actor, summary, current)
            if rows is None:
                result[status_key] = "snapshot_unavailable"
                continue
            if resource == "earnings":
                result["platform_bounty_awards"] = self._matching_awards(
                    rows, report_id, program_id, summary["recorded_at"],
                    summary["collection_sha256"])
                result["platform_bounty_award_observed"] = bool(
                    result["platform_bounty_awards"])
                result["earnings_read_status"] = "snapshot_observed"
            else:
                result["account_payout_observations"] = self._payouts(rows)
                result["account_payout_observation_available"] = True
                result["payout_read_status"] = "snapshot_observed"
        read_statuses = (result["report_state_read_status"],
                         result["earnings_read_status"],
                         result["payout_read_status"])
        if any(value in {"unavailable", "snapshot_unavailable"}
               for value in read_statuses):
            result["outcome_tracking_status"] = "reads_partially_unavailable"
        elif all(value in {"observed", "snapshot_observed"}
                 for value in read_statuses):
            result["outcome_tracking_status"] = "current_reads_available"
        return result

    def _snapshot_objects(self, actor: dict, summary: dict,
                          current: datetime) -> list[dict] | None:
        count = summary["object_count"]
        if (type(summary.get("collection_sha256")) is not str
                or _SHA.fullmatch(summary["collection_sha256"]) is None):
            return None
        objects = []
        try:
            offset = 0
            while offset < count or offset == 0:
                page = self.financial_reader.detail(actor, summary["run_id"],
                    offset=offset, limit=100)
                if (type(page) is not dict
                        or page.get("run_id") != summary["run_id"]
                        or page.get("collection_sha256") != summary["collection_sha256"]
                        or page.get("resource") != summary["resource"]
                        or page.get("recorded_at") != summary["recorded_at"]
                        or page.get("transport_receipts_verified") is not True
                        or page.get("platform_account_identity_verified") is not False
                        or page.get("account_history_complete_verified") is not False
                        or summary["account_history_complete_verified"] is not False
                        or page.get("pagination_exhausted") is not True
                        or type(page.get("objects")) is not list
                        or len(page["objects"]) > 100
                        or type(page.get("object_sha256s")) is not list
                        or len(page["object_sha256s"]) != len(page["objects"])):
                    return None
                for item, digest in zip(page["objects"], page["object_sha256s"]):
                    encoded = json.dumps(item, sort_keys=True,
                        separators=(",", ":"), ensure_ascii=True,
                        allow_nan=False).encode("ascii")
                    if (type(item) is not dict or type(digest) is not str
                            or hashlib.sha256(encoded).hexdigest() != digest):
                        return None
                    objects.append(item)
                offset += len(page["objects"])
                if len(objects) > _MAX_FINANCIAL_OBJECTS:
                    return None
                if not page.get("more_objects_available"):
                    break
                if not page["objects"]:
                    return None
            if len(objects) != count or int(current.timestamp()) >= summary["expires_at"]:
                return None
            return objects
        except Exception:
            return None

    @staticmethod
    def _matching_awards(rows: list[dict], report_id: str, program_id: str,
                         observed_at: int, collection_sha256: str) -> list[dict]:
        matches = []
        for row in rows:
            if type(row) is not dict or row.get("earning_type") != "earning-bounty-earned":
                continue
            bounty = row.get("bounty")
            if (type(bounty) is not dict
                    or bounty.get("report_platform_id") != report_id
                    or row.get("program_platform_id") != program_id
                    or type(bounty.get("awarded_amount_microunits")) is not int
                    or bounty["awarded_amount_microunits"] < 0
                    or type(bounty.get("awarded_currency")) is not str
                    or not re.fullmatch(r"[A-Z]{3}", bounty["awarded_currency"])
                    or row.get("receipt_verified") is not False
                    or bounty.get("recipient_share_verified") is not False):
                continue
            matches.append({
                "earning_platform_id": row.get("platform_id"),
                "bounty_platform_id": bounty.get("platform_id"),
                "awarded_amount_microunits": bounty["awarded_amount_microunits"],
                "awarded_bonus_microunits": bounty.get("awarded_bonus_microunits"),
                "currency": bounty["awarded_currency"],
                "award_created_at": bounty.get("created_at"),
                "observed_at": observed_at,
                "collection_sha256": collection_sha256,
                "platform_award_observed": True,
                "account_identity_verified": False,
                "recipient_share_verified": False,
                "payment_received_verified": False,
            })
        return matches

    @staticmethod
    def _payouts(rows: list[dict]) -> list[dict]:
        result = []
        for row in rows:
            if type(row) is not dict:
                continue
            amount = row.get("amount_microunits")
            currency = row.get("amount_currency")
            if (type(amount) is not int or amount < 0
                    or type(currency) is not str
                    or not re.fullmatch(r"[A-Z]{3}", currency)
                    or row.get("receipt_verified") is not False
                    or row.get("report_allocation_verified") is not False):
                continue
            result.append({"amount_microunits": amount,
                "currency": currency, "paid_out_at": row.get("paid_out_at"),
                "platform_status": row.get("platform_status"),
                "payout_provider": row.get("payout_provider"),
                "report_allocation_verified": False,
                "bank_receipt_verified": False})
        return result
