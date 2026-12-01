"""Read current retained HackerOne policy focus for one exact opportunity.

All data comes from the existing private inventory and review tables.  This
reader makes no platform or target request and creates no testing permission.
It rechecks the complete current source chain and an independent method review
before projecting exact quoted security-focus spans for scanner planning.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from typing import Callable

from sqlalchemy import select

from .database import (opportunity_review_heads as review_heads,
                       opportunity_reviews as reviews)
from .discovery_access import _digest, _now_ms
from .hackerone_scope_matching import require_asset
from .inventory_retention import check as check_retention
from .opportunities import _freshness, _integrity, DEFAULT_MAX_AGE_SECONDS
from .opportunity_review import OpportunityReview
from .scanner_hackerone_opportunity import (
    TrustedHackerOneMethodReview, read_current_hackerone_opportunity,
)
from .scanner_job_intake import CurrentProgramOpportunity, _opportunity_shape
from .scanner_policy_focus import (
    PolicyFocusHeld, PolicyFocusProjection, PolicyFocusSource,
    project_policy_focus,
)


class HackerOnePolicySourceHeld(ValueError):
    """Current retained policy, scope, exclusions, or review did not verify."""


@dataclass(frozen=True)
class HackerOnePolicyFocusHold:
    reason: str
    owner_id: str
    program_id: str
    target_url: str
    planning_only: bool = True


def _source(kind: str, source_id: str, scope_id: str | None,
            disposition: str, text: str) -> PolicyFocusSource:
    return PolicyFocusSource(kind, source_id, scope_id, disposition, text,
                             hashlib.sha256(text.encode("utf-8")).hexdigest())


def _stable_context(context: dict) -> dict:
    return {key: value for key, value in context.items() if key != "now"}


def _read_current_sources(engine, actor: dict,
                          opportunity: CurrentProgramOpportunity
                          ) -> tuple[tuple[PolicyFocusSource, ...], datetime]:
    """Reconstruct the *whole* bounded source set from one current DB view."""
    owner_id = opportunity.owner_id
    program_id = opportunity.program_id
    service = OpportunityReview(engine)
    with engine.connect() as conn:
        service._actor(conn, actor)
        retention = check_retention(conn, owner_id, required=True)
        program = service.inventory._program(conn, owner_id, program_id)
        catalog = service.inventory._head(conn, owner_id)
        if catalog is None or program["snapshot_id"] is None:
            raise HackerOnePolicySourceHeld("Current program inventory unavailable")
        snapshot = service._snapshot(conn, actor, program_id,
                                     program["snapshot_id"])
        context = service._context(conn, actor, program_id, snapshot)
        row = conn.execute(select(reviews).join(review_heads,
            review_heads.c.review_id == reviews.c.id).where(
            review_heads.c.owner_id == owner_id,
            review_heads.c.platform_id == program_id,
            reviews.c.owner_id == owner_id,
            reviews.c.platform_id == program_id)).mappings().first()
        if row is None:
            raise HackerOnePolicySourceHeld("Current planning review unavailable")
        review = _integrity(dict(row))
        payload = review["payload"]
        now = _now_ms(conn) // 1000
        inputs = {key: payload.get(key) for key in (
            "snapshot_id", "decision", "scope_ids", "rationale",
            "policy_reference", "core_platform_policy_reference",
            "policy_and_restrictions_reviewed", "scope_rules")}
        if (not context["current"] or not context["recent"]
                or snapshot["payload"]["program"].get("submission_state") != "open"
                or payload.get("version") != "program-planning-assessment-v2"
                or review["input_sha256"] != _digest(inputs)
                or review["active"] is not True
                or type(payload.get("expires_at")) is not int
                or payload["expires_at"] <= now
                or payload.get("decision") != "consider_for_planning"
                or payload.get("policy_and_restrictions_reviewed") is not True
                or payload.get("testing_authorized") is not False
                or payload.get("submission_authorized") is not False
                or payload.get("inventory_context_sha256") != context["sha256"]
                or type(payload.get("scope_rules")) is not dict):
            raise HackerOnePolicySourceHeld("Planning review is stale or incomplete")
        rules = payload["scope_rules"]
        try:
            require_asset(opportunity.target_url,
                opportunity.selected_scope_id, context["scopes"], rules,
                payload["scope_ids"])
        except (TypeError, ValueError, KeyError) as exc:
            raise HackerOnePolicySourceHeld("Exact URL outside reviewed scope") from exc
        selected = [row for row in context["scopes"]
                    if row["platform_id"] == opportunity.selected_scope_id]
        if (len(selected) != 1
                or type(payload.get("selected_scope_sha256")) is not dict
                or payload["selected_scope_sha256"].get(
                    opportunity.selected_scope_id) != _digest(selected[0])):
            raise HackerOnePolicySourceHeld("Selected scope binding changed")
        policy = snapshot["payload"]["program"].get("policy")
        if type(policy) is not str or not policy or len(policy) > 262144:
            raise HackerOnePolicySourceHeld("Complete retained policy unavailable")
        catalog_age = _freshness(conn, owner_id, catalog, now,
                                 DEFAULT_MAX_AGE_SECONDS)
        snapshot_age = _freshness(conn, owner_id, snapshot, now,
                                  DEFAULT_MAX_AGE_SECONDS)
        if (catalog_age["status"] != "recently_collected"
                or snapshot_age["status"] != "recently_collected"
                or type(retention.get("expires_at_ms")) is not int):
            raise HackerOnePolicySourceHeld("Source freshness unavailable")
        observed_at = min(catalog_age["oldest_collected_at"],
                          snapshot_age["oldest_collected_at"])
        expiry = min(payload["expires_at"],
                     retention["expires_at_ms"] // 1000,
                     observed_at + DEFAULT_MAX_AGE_SECONDS)
        if (not observed_at <= now < expiry
                or opportunity.platform != "hackerone"
                or opportunity.review_id != review["id"]
                or opportunity.inventory_context_sha256 != context["sha256"]
                or opportunity.scope_rules_sha256 != _digest(rules)
                or opportunity.policy_sha256 != hashlib.sha256(
                    policy.encode("utf-8")).hexdigest()
                or opportunity.observed_at != observed_at
                or opportunity.expires_at > expiry):
            raise HackerOnePolicySourceHeld("Opportunity no longer matches source")

        instruction = selected[0].get("instruction")
        if instruction is None:
            instruction = ""
        if type(instruction) is not str:
            raise HackerOnePolicySourceHeld("Selected scope instruction invalid")
        sources = [
            _source("policy", "policy:" + review["id"], None, "policy", policy),
            _source("scope_instruction", "scope:" + opportunity.selected_scope_id,
                    opportunity.selected_scope_id, "in_scope", instruction),
        ]
        # Category and details are separate exact retained fields.  Omitting
        # overlong/too-many exclusions would incorrectly imply a complete
        # review, so the focus projection holds instead.
        for exclusion in context["exclusions"]:
            identifier = exclusion["platform_id"]
            category = exclusion.get("category")
            details = exclusion.get("details")
            if type(category) is not str or not category.strip():
                raise HackerOnePolicySourceHeld("Exclusion category unavailable")
            sources.append(_source("program_exclusion",
                "exclusion:" + identifier + ":category", None,
                "out_of_scope", category))
            if details is not None and details != "":
                if type(details) is not str:
                    raise HackerOnePolicySourceHeld("Exclusion detail invalid")
                sources.append(_source("program_exclusion",
                    "exclusion:" + identifier + ":details", None,
                    "out_of_scope", details))
        if len(sources) > 102:
            raise HackerOnePolicySourceHeld("Complete exclusions exceed focus bound")

        # A READ COMMITTED transaction may see new heads between statements.
        # Recheck the source chain before returning; the public projection
        # repeats both source and opportunity reads and runtime checks again.
        fresh_program = service.inventory._program(conn, owner_id, program_id)
        fresh_catalog = service.inventory._head(conn, owner_id)
        fresh_snapshot = service._snapshot(conn, actor, program_id,
                                           fresh_program["snapshot_id"])
        fresh_context = service._context(conn, actor, program_id,
                                         fresh_snapshot)
        fresh_retention = check_retention(conn, owner_id, required=True)
        fresh_row = conn.execute(select(reviews).join(review_heads,
            review_heads.c.review_id == reviews.c.id).where(
            review_heads.c.owner_id == owner_id,
            review_heads.c.platform_id == program_id,
            reviews.c.owner_id == owner_id,
            reviews.c.platform_id == program_id)).mappings().first()
        if (fresh_program != program or fresh_catalog != catalog
                or fresh_snapshot != snapshot
                or _stable_context(fresh_context) != _stable_context(context)
                or fresh_retention != retention or fresh_row is None
                or _integrity(dict(fresh_row)) != review
                or not fresh_context["current"] or not fresh_context["recent"]
                or _now_ms(conn) // 1000 >= opportunity.expires_at):
            raise HackerOnePolicySourceHeld("Current source changed during read")
        return tuple(sources), datetime.fromtimestamp(now, timezone.utc)


def read_current_hackerone_policy_focus(
    engine, actor: dict, opportunity: CurrentProgramOpportunity, *,
    load_trusted_method_review: Callable[[str, str, str, str],
                                         TrustedHackerOneMethodReview | None],
    authenticate_trusted_method_review: Callable[[TrustedHackerOneMethodReview],
                                                 bool],
) -> PolicyFocusProjection | HackerOnePolicyFocusHold:
    """Return a current planning focus or a typed hold, never test authority."""
    owner_id = actor.get("id") if type(actor) is dict else None
    program_id = opportunity.program_id if type(opportunity) is CurrentProgramOpportunity else None
    target_url = opportunity.target_url if type(opportunity) is CurrentProgramOpportunity else None
    def hold(reason: str) -> HackerOnePolicyFocusHold:
        return HackerOnePolicyFocusHold(reason, owner_id, program_id, target_url)
    if (type(opportunity) is not CurrentProgramOpportunity
            or owner_id != opportunity.owner_id
            or not _opportunity_shape(opportunity, owner_id=owner_id,
                platform="hackerone", program_id=program_id,
                target_url=target_url)
            or not callable(load_trusted_method_review)
            or not callable(authenticate_trusted_method_review)):
        return hold("invalid_or_untrusted_input")

    def fresh_opportunity() -> CurrentProgramOpportunity | None:
        result = read_current_hackerone_opportunity(engine, actor,
            program_id, target_url,
            load_trusted_method_review=load_trusted_method_review,
            authenticate_trusted_method_review=authenticate_trusted_method_review)
        return result if type(result) is CurrentProgramOpportunity else None

    try:
        if fresh_opportunity() != opportunity:
            return hold("current_opportunity_changed")
        sources, moment = _read_current_sources(engine, actor, opportunity)
        result = project_policy_focus(opportunity, sources,
            authenticate_opportunity=lambda value:
                fresh_opportunity() == value,
            authenticate_current_sources=lambda value, candidate:
                _read_current_sources(engine, actor, value)[0] == candidate,
            now=moment)
        if fresh_opportunity() != opportunity:
            return hold("current_opportunity_changed")
        return result
    except (HackerOnePolicySourceHeld, PolicyFocusHeld):
        return hold("current_policy_focus_unavailable")
    except Exception:
        return hold("current_inventory_or_review_unavailable")
