"""Read one current HackerOne planning asset for scanner intake, offline.

The retained catalogue and human planning assessment do not permit testing.
This adapter additionally requires a separately authenticated exact method
review, and the scanner still requires its own independent grant. It makes no
HackerOne or target request and never creates either review or grant.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
from typing import Callable

from sqlalchemy import select

from .accounts import AccessDenied
from .database import (opportunity_review_heads as review_heads,
                       opportunity_reviews as reviews)
from .discovery_access import _digest, _now_ms
from .hackerone_discovery import _identifier
from .hackerone_scope_matching import require_asset
from .inventory_retention import check as check_retention
from .opportunities import _freshness, _integrity, DEFAULT_MAX_AGE_SECONDS
from .opportunity_review import OpportunityReview
from .scanner_job_intake import (
    CurrentProgramOpportunity, _exact_web_url, _opportunity_shape,
)


_HEX = re.compile(r"[0-9a-f]{64}\Z")
_METHOD = re.compile(r"[A-Z]{3,10}\Z")


@dataclass(frozen=True)
class TrustedHackerOneMethodReview:
    """Projection of an independently authenticated exact policy/method review.

    Constructing this object is not approval. Its authenticator must consult a
    separate protected source. Full context and review digests bind exclusions,
    the selected scope and reviewed restrictions to that source.
    """

    owner_id: str
    platform: str
    program_id: str
    review_id: str
    review_payload_sha256: str
    inventory_context_sha256: str
    scope_rules_sha256: str
    exclusion_context_sha256: str
    policy_sha256: str
    selected_scope_id: str
    target_url: str
    reviewed_methods: tuple[str, ...]
    reviewed_at: int
    expires_at: int
    active: bool
    core_platform_restrictions_reviewed: bool


@dataclass(frozen=True)
class HackerOneOpportunityHold:
    reason: str
    owner_id: str
    program_id: str
    target_url: str
    review_id: str | None = None
    planning_only: bool = True


def _hold(reason: str, owner_id: str, program_id: str, target_url: str,
          review_id: str | None = None) -> HackerOneOpportunityHold:
    return HackerOneOpportunityHold(reason, owner_id, program_id, target_url,
                                    review_id)


def _method_matches(
    method: object, *, owner_id: str, program_id: str, review: dict,
    context: dict, rules_sha256: str, exclusions_sha256: str,
    policy_sha256: str, target_url: str, now: int,
) -> bool:
    if type(method) is not TrustedHackerOneMethodReview:
        return False
    expected = (
        (method.owner_id, owner_id), (method.platform, "hackerone"),
        (method.program_id, program_id), (method.review_id, review["id"]),
        (method.review_payload_sha256, review["payload_sha256"]),
        (method.inventory_context_sha256, context["sha256"]),
        (method.scope_rules_sha256, rules_sha256),
        (method.exclusion_context_sha256, exclusions_sha256),
        (method.policy_sha256, policy_sha256),
        (method.target_url, target_url),
    )
    return (all(type(left) is type(right) and left == right
                for left, right in expected)
        and all(type(value) is str and _HEX.fullmatch(value)
                for value in (method.review_payload_sha256,
                    method.inventory_context_sha256, method.scope_rules_sha256,
                    method.exclusion_context_sha256, method.policy_sha256))
        and type(method.selected_scope_id) is str
        and method.selected_scope_id in review["payload"]["scope_ids"]
        and type(method.reviewed_methods) is tuple
        and 1 <= len(method.reviewed_methods) <= 8
        and len(set(method.reviewed_methods)) == len(method.reviewed_methods)
        and all(type(value) is str and _METHOD.fullmatch(value)
                for value in method.reviewed_methods)
        and type(method.reviewed_at) is int
        and type(method.expires_at) is int
        and 0 < method.reviewed_at <= now < method.expires_at
        and type(method.active) is bool and method.active is True
        and type(method.core_platform_restrictions_reviewed) is bool
        and method.core_platform_restrictions_reviewed is True)


def _native_authenticated_method_reader(engine, reader, authenticator) -> bool:
    """Recognize only the concrete reader that already authenticates its result.

    Native load verifies the private MAC, current approval/owner/source, and
    re-reads the private record before returning. Its authenticate method is
    exactly another load/equality check. Keep both initial and final full loads
    below, but avoid doubling each one. Unknown/wrapped/subclass readers must
    still pass their independently supplied authenticator.
    """
    from types import MethodType
    from .scanner_hackerone_method_review_store import PrivateHackerOneMethodReviewStore
    return (type(reader) is MethodType and type(authenticator) is MethodType
        and type(reader.__self__) is PrivateHackerOneMethodReviewStore
        and authenticator.__self__ is reader.__self__
        and reader.__self__.engine is engine
        and reader.__func__ is PrivateHackerOneMethodReviewStore.load
        and authenticator.__func__ is PrivateHackerOneMethodReviewStore.authenticate)


def read_current_hackerone_opportunity(
    engine, actor: dict, program_id: str, target_url: str, *,
    load_trusted_method_review: Callable[[str, str, str, str],
                                         TrustedHackerOneMethodReview | None],
    authenticate_trusted_method_review: Callable[[TrustedHackerOneMethodReview],
                                                 bool],
) -> CurrentProgramOpportunity | HackerOneOpportunityHold:
    """Project one exact current reviewed asset; never imply scan permission.

    Both callbacks must consult an independent protected method-policy source.
    The caller must separately authenticate the returned opportunity and the
    scanner grant at runtime. A catalogue listing is never that grant.
    """
    owner_id = actor.get("id") if type(actor) is dict else None
    if (type(owner_id) is not str or not owner_id or type(program_id) is not str
            or not _exact_web_url(target_url)):
        return _hold("invalid_exact_request", owner_id, program_id, target_url)
    try:
        _identifier(program_id)
    except ValueError:
        return _hold("invalid_exact_request", owner_id, program_id, target_url)
    if (not callable(load_trusted_method_review)
            or not callable(authenticate_trusted_method_review)):
        return _hold("trusted_method_review_unavailable", owner_id,
                     program_id, target_url)
    service = OpportunityReview(engine)
    try:
        # All database reads share one transaction and its owner/retention gate.
        with engine.connect() as conn:
            service._actor(conn, actor)
            retention = check_retention(conn, owner_id, required=True)
            program = service.inventory._program(conn, owner_id, program_id)
            catalog = service.inventory._head(conn, owner_id)
            current_snapshot_id = program["snapshot_id"]
            if catalog is None or current_snapshot_id is None:
                return _hold("current_inventory_unavailable", owner_id,
                             program_id, target_url)
            snapshot = service._snapshot(conn, actor, program_id,
                                         current_snapshot_id)
            context = service._context(conn, actor, program_id, snapshot)
            # This worker is for bounty research, not general unpaid
            # disclosure. Keep programs with an unknown reward setting out of
            # the scanner queue instead of treating an open program as an
            # earning opportunity.
            bounty_eligibility = snapshot["payload"]["program"].get(
                "offers_bounties")
            if bounty_eligibility is not True:
                reason = ("program_bounty_eligibility_unknown"
                    if bounty_eligibility is None
                    else "program_does_not_offer_bounties")
                return _hold(reason, owner_id, program_id, target_url)
            row = conn.execute(select(reviews).join(review_heads,
                review_heads.c.review_id == reviews.c.id).where(
                    review_heads.c.owner_id == owner_id,
                    review_heads.c.platform_id == program_id,
                    reviews.c.owner_id == owner_id,
                    reviews.c.platform_id == program_id)).mappings().first()
            if row is None:
                return _hold("current_review_unavailable", owner_id,
                             program_id, target_url)
            review = _integrity(dict(row))
            payload = review["payload"]
            now = _now_ms(conn) // 1000
            review_inputs = {key: payload.get(key) for key in (
                "snapshot_id", "decision", "scope_ids", "rationale",
                "policy_reference", "core_platform_policy_reference",
                "policy_and_restrictions_reviewed", "scope_rules")}
            if (not context["current"] or not context["recent"]
                    or snapshot["payload"]["program"].get("submission_state") != "open"
                    or payload.get("version") != "program-planning-assessment-v2"
                    or review["input_sha256"] != _digest(review_inputs)
                    or review["active"] is not True
                    or type(payload.get("expires_at")) is not int
                    or payload["expires_at"] <= now
                    or payload.get("decision") != "consider_for_planning"
                    or payload.get("policy_and_restrictions_reviewed") is not True
                    or payload.get("testing_authorized") is not False
                    or payload.get("submission_authorized") is not False
                    or payload.get("inventory_context_sha256") != context["sha256"]
                    or payload.get("scope_rules") is None):
                return _hold("review_not_current_or_complete", owner_id,
                             program_id, target_url, review["id"])
            rules = payload["scope_rules"]
            # Full rules must be checked against every retained structured
            # scope; require_asset also applies every reviewed exclusion veto.
            rules_sha256 = _digest(rules)
            exclusions_sha256 = _digest(context["exclusions"])
            policy = snapshot["payload"]["program"].get("policy")
            if type(policy) is not str or not policy or len(policy) > 262144:
                return _hold("policy_unavailable", owner_id, program_id,
                             target_url, review["id"])
            policy_sha256 = hashlib.sha256(policy.encode("utf-8")).hexdigest()
            catalog_age = _freshness(conn, owner_id, catalog, now,
                                     DEFAULT_MAX_AGE_SECONDS)
            snapshot_age = _freshness(conn, owner_id, snapshot, now,
                                      DEFAULT_MAX_AGE_SECONDS)
            if (catalog_age["status"] != "recently_collected"
                    or snapshot_age["status"] != "recently_collected"
                    or type(retention.get("expires_at_ms")) is not int):
                return _hold("source_freshness_unavailable", owner_id,
                             program_id, target_url, review["id"])
            observed_at = min(catalog_age["oldest_collected_at"],
                              snapshot_age["oldest_collected_at"])
            try:
                method = load_trusted_method_review(owner_id, "hackerone",
                    program_id, target_url)
            except Exception:
                method = None
            if method is None:
                return _hold("trusted_method_review_unavailable", owner_id,
                             program_id, target_url, review["id"])
            try:
                authenticated = (_native_authenticated_method_reader(engine,
                    load_trusted_method_review, authenticate_trusted_method_review)
                    or authenticate_trusted_method_review(method))
            except Exception:
                authenticated = False
            if authenticated is not True:
                return _hold("trusted_method_review_not_authenticated", owner_id,
                             program_id, target_url, review["id"])
            if not _method_matches(method, owner_id=owner_id,
                    program_id=program_id, review=review, context=context,
                    rules_sha256=rules_sha256,
                    exclusions_sha256=exclusions_sha256,
                    policy_sha256=policy_sha256, target_url=target_url,
                    now=now):
                return _hold("trusted_method_review_mismatch", owner_id,
                             program_id, target_url, review["id"])
            try:
                require_asset(target_url, method.selected_scope_id,
                    context["scopes"], rules, payload["scope_ids"])
            except (AccessDenied, ValueError, KeyError, TypeError):
                return _hold("target_not_in_reviewed_scope", owner_id,
                             program_id, target_url, review["id"])
            selected = [scope for scope in context["scopes"]
                if scope["platform_id"] == method.selected_scope_id]
            if (len(selected) != 1
                    or type(payload.get("selected_scope_sha256")) is not dict
                    or payload["selected_scope_sha256"].get(
                        method.selected_scope_id) != _digest(selected[0])):
                return _hold("selected_scope_binding_changed", owner_id,
                             program_id, target_url, review["id"])
            expiry = min(payload["expires_at"], method.expires_at,
                retention["expires_at_ms"] // 1000,
                observed_at + DEFAULT_MAX_AGE_SECONDS)
            if not observed_at <= now < expiry:
                return _hold("opportunity_expired", owner_id, program_id,
                             target_url, review["id"])
            result = CurrentProgramOpportunity(
                owner_id=owner_id, platform="hackerone",
                program_id=program_id, review_id=review["id"],
                inventory_context_sha256=context["sha256"],
                scope_rules_sha256=rules_sha256,
                selected_scope_id=method.selected_scope_id,
                policy_sha256=policy_sha256, target_url=target_url,
                reviewed_methods=method.reviewed_methods,
                observed_at=observed_at, expires_at=expiry,
                current=True, reviewed_in_scope=True,
                platform_program_handle=program["handle"].lower())
            if not _opportunity_shape(result, owner_id=owner_id,
                    platform="hackerone", program_id=program_id,
                    target_url=target_url):
                return _hold("opportunity_projection_invalid", owner_id,
                             program_id, target_url, review["id"])
            # A method source that changes during this transaction cannot be
            # used as a stable planning handoff.
            try:
                fresh_method = load_trusted_method_review(owner_id,
                    "hackerone", program_id, target_url)
                stable_method = (fresh_method == method
                    and type(fresh_method) is TrustedHackerOneMethodReview
                    and (_native_authenticated_method_reader(engine,
                        load_trusted_method_review, authenticate_trusted_method_review)
                        or authenticate_trusted_method_review(fresh_method) is True))
            except Exception:
                stable_method = False
            if not stable_method:
                return _hold("trusted_method_review_changed", owner_id,
                             program_id, target_url, review["id"])
            # A READ COMMITTED transaction can observe newer rows between
            # statements. Recheck heads, source manifests, review, and the
            # retention bound before returning; runtime must check again.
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
            stable_context = {key: value for key, value in context.items()
                              if key != "now"}
            fresh_stable_context = {key: value for key, value in
                                    fresh_context.items() if key != "now"}
            if (fresh_program != program or fresh_catalog != catalog
                    or fresh_snapshot != snapshot
                    or fresh_stable_context != stable_context
                    or fresh_retention != retention or fresh_row is None
                    or _integrity(dict(fresh_row)) != review
                    or not fresh_context["current"]
                    or not fresh_context["recent"]
                    or _now_ms(conn) // 1000 >= expiry):
                return _hold("current_record_changed", owner_id, program_id,
                             target_url, review["id"])
            return result
    except Exception:
        return _hold("current_inventory_or_review_unavailable", owner_id,
                     program_id, target_url)


@dataclass(frozen=True)
class ExactCurrentHackerOneOpportunityReader:
    """Full authenticated reads for one fixed owner/program/target identity.

    This adapter retains no opportunity snapshot. Each load executes the
    complete current-source reader including its final freshness fences.
    """
    engine: object
    owner_id: str
    program_id: str
    target_url: str
    method_review_store: object

    def __post_init__(self):
        from .scanner_hackerone_method_review_store import PrivateHackerOneMethodReviewStore
        from .scanner_job_intake import _id
        if (not _id(self.owner_id) or not _id(self.program_id)
                or not _exact_web_url(self.target_url)
                or type(self.method_review_store) is not PrivateHackerOneMethodReviewStore
                or self.method_review_store.engine is not self.engine):
            raise ValueError("Exact current opportunity reader binding required")

    def load(self, owner, platform, program, target):
        if (owner, platform, program, target) != (
                self.owner_id, "hackerone", self.program_id, self.target_url):
            return None
        try:
            value = read_current_hackerone_opportunity(self.engine,
                {"id": self.owner_id, "role": "owner"}, self.program_id, self.target_url,
                load_trusted_method_review=self.method_review_store.load,
                authenticate_trusted_method_review=self.method_review_store.authenticate)
        except Exception:
            return None
        return value if type(value) is CurrentProgramOpportunity else None

    def authenticate(self, value):
        return (type(value) is CurrentProgramOpportunity
            and self.load(value.owner_id, value.platform,
                          value.program_id, value.target_url) == value)
