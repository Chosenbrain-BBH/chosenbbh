"""Fail-closed, offline handoff from a current program review to scanner planning.

The existing opportunity catalogue and human planning assessment explicitly do
not authorize testing. This boundary requires *separate*, protected-store
readers and authenticators for both the current program/rules and a scanner
grant. It neither creates a grant nor starts a scanner. No protected-store
adapter for a general scanner grant exists yet; until one is supplied, intake
returns a typed hold.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import re
from typing import Callable

from .scanner_campaign_plan import (
    ReviewedAuthorization, ReviewedScope, _scope_binding, _valid_target,
    plan_campaign,
)


_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_PLATFORM = re.compile(r"[a-z][a-z0-9_-]{0,39}\Z")
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_METHOD = re.compile(r"[A-Z]{3,10}\Z")
_HACKERONE_SCOPE_ID = re.compile(r"[1-9][0-9]{0,29}\Z")


@dataclass(frozen=True)
class CurrentProgramOpportunity:
    """Authenticated projection of one current, exact, reviewed web asset.

    The supplying reader must bind the full current policy, scope rules and
    exclusions into ``inventory_context_sha256`` and ``scope_rules_sha256``.
    ``reviewed_methods`` may not be guessed from an opportunity listing.
    """

    owner_id: str
    platform: str
    program_id: str
    review_id: str
    inventory_context_sha256: str
    scope_rules_sha256: str
    selected_scope_id: str
    policy_sha256: str
    target_url: str
    reviewed_methods: tuple[str, ...]
    observed_at: int
    expires_at: int
    current: bool
    reviewed_in_scope: bool
    platform_program_handle: str | None = None


@dataclass(frozen=True)
class TrustedScannerGrant:
    """Projection read from a separate authenticated scanner-grant record.

    Merely constructing this dataclass grants nothing. The caller's grant
    authenticator must compare it with an independently stored approval.
    """

    owner_id: str
    platform: str
    program_id: str
    review_id: str
    inventory_context_sha256: str
    scope_rules_sha256: str
    selected_scope_id: str
    policy_sha256: str
    target_url: str
    http_method: str
    expires_at: int
    max_total_requests: int
    scope_max_requests: int
    allowed_tools: tuple[str, ...]
    allowed_operations: tuple[str, ...]
    grant_binding_sha256: str
    authorization: ReviewedAuthorization


@dataclass(frozen=True)
class ScannerIntakeHold:
    reason: str
    owner_id: str
    platform: str
    program_id: str
    target_url: str
    review_id: str | None = None
    inventory_context_sha256: str | None = None
    scope_rules_sha256: str | None = None
    selected_scope_id: str | None = None
    policy_sha256: str | None = None
    reviewed_methods: tuple[str, ...] = ()
    expires_at: int | None = None
    planning_only: bool = True


@dataclass(frozen=True)
class ScannerIntakeHandoff:
    """Exact planning input; runtime must re-read both records before use."""

    owner_id: str
    platform: str
    program_id: str
    target_url: str
    http_method: str
    review_id: str
    inventory_context_sha256: str
    scope_rules_sha256: str
    selected_scope_id: str
    policy_sha256: str
    grant_binding_sha256: str
    scope_binding_sha256: str
    expires_at: int
    max_total_requests: int
    scope_max_requests: int
    authorization: ReviewedAuthorization
    planning_only: bool = True


def _hex(value: object) -> bool:
    return type(value) is str and _HEX.fullmatch(value) is not None


def _id(value: object) -> bool:
    return type(value) is str and _ID.fullmatch(value) is not None


def _exact_web_url(value: object) -> bool:
    return (type(value) is str and _valid_target(ReviewedScope(
        "web", value, ("captured_web_page",), ("INSPECT_CAPTURED_PAGE",))))


def _hold(reason: str, owner_id: str, platform: str, program_id: str,
          target_url: str, opportunity: CurrentProgramOpportunity | None = None
          ) -> ScannerIntakeHold:
    if type(opportunity) is not CurrentProgramOpportunity:
        return ScannerIntakeHold(reason, owner_id, platform, program_id, target_url)
    return ScannerIntakeHold(reason, owner_id, platform, program_id, target_url,
        opportunity.review_id, opportunity.inventory_context_sha256,
        opportunity.scope_rules_sha256, opportunity.selected_scope_id,
        opportunity.policy_sha256, opportunity.reviewed_methods,
        opportunity.expires_at)


def _opportunity_shape(value: object, *, owner_id: str, platform: str,
                       program_id: str, target_url: str) -> bool:
    handle_valid = (value.platform_program_handle is None
        if type(value) is CurrentProgramOpportunity and platform != "hackerone"
        else type(value) is CurrentProgramOpportunity
            and type(value.platform_program_handle) is str
            and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,99}",
                             value.platform_program_handle) is not None)
    scope_id_valid = (platform != "hackerone"
        or type(value) is CurrentProgramOpportunity
            and _HACKERONE_SCOPE_ID.fullmatch(value.selected_scope_id) is not None)
    return (type(value) is CurrentProgramOpportunity
        and handle_valid and scope_id_valid
        and value.owner_id == owner_id and value.platform == platform
        and value.program_id == program_id and value.target_url == target_url
        and _id(value.review_id) and _id(value.selected_scope_id)
        and all(_hex(item) for item in (
            value.inventory_context_sha256, value.scope_rules_sha256,
            value.policy_sha256))
        and _exact_web_url(value.target_url)
        and type(value.reviewed_methods) is tuple
        and 1 <= len(value.reviewed_methods) <= 8
        and len(set(value.reviewed_methods)) == len(value.reviewed_methods)
        and all(type(method) is str and _METHOD.fullmatch(method)
                for method in value.reviewed_methods)
        and type(value.observed_at) is int and type(value.expires_at) is int
        and 0 < value.observed_at < value.expires_at
        and type(value.current) is bool
        and type(value.reviewed_in_scope) is bool)


def _grant_matches(grant: object, opportunity: CurrentProgramOpportunity,
                   now: datetime) -> bool:
    if type(grant) is not TrustedScannerGrant:
        return False
    authorization = grant.authorization
    if (type(authorization) is not ReviewedAuthorization
            or type(authorization.scopes) is not tuple
            or len(authorization.scopes) != 1):
        return False
    scope = authorization.scopes[0]
    if type(scope) is not ReviewedScope:
        return False
    try:
        plan_campaign(authorization, (), (), now=now)
    except (TypeError, ValueError):
        return False
    expected = (
        (grant.owner_id, opportunity.owner_id),
        (grant.platform, opportunity.platform),
        (grant.program_id, opportunity.program_id),
        (grant.review_id, opportunity.review_id),
        (grant.inventory_context_sha256, opportunity.inventory_context_sha256),
        (grant.scope_rules_sha256, opportunity.scope_rules_sha256),
        (grant.selected_scope_id, opportunity.selected_scope_id),
        (grant.policy_sha256, opportunity.policy_sha256),
        (grant.target_url, opportunity.target_url),
        (authorization.owner_id, opportunity.owner_id),
        (authorization.policy_sha256, opportunity.policy_sha256),
        (scope.target, opportunity.target_url),
        (grant.max_total_requests, authorization.max_total_requests),
        (grant.scope_max_requests, scope.max_requests),
        (grant.allowed_tools, scope.allowed_tools),
        (grant.allowed_operations, scope.allowed_operations),
    )
    return (all(left == right and type(left) is type(right)
                for left, right in expected)
        and _hex(grant.grant_binding_sha256)
        and type(grant.http_method) is str
        and grant.http_method in opportunity.reviewed_methods
        and type(grant.expires_at) is int
        and grant.expires_at == int(authorization.expires_at.timestamp())
        and int(now.timestamp()) < grant.expires_at
        and grant.expires_at <= opportunity.expires_at
        and authorization.active is True
        and authorization.reviewed_at <= now < authorization.expires_at
        and scope.kind == "web")


def _native_authenticated_opportunity_reader(reader, authenticator) -> bool:
    """Only the exact fixed-identity full source reader authenticates on load."""
    from types import MethodType
    from .scanner_hackerone_opportunity import ExactCurrentHackerOneOpportunityReader
    return (type(reader) is MethodType and type(authenticator) is MethodType
        and type(reader.__self__) is ExactCurrentHackerOneOpportunityReader
        and authenticator.__self__ is reader.__self__
        and reader.__func__ is ExactCurrentHackerOneOpportunityReader.load
        and authenticator.__func__ is ExactCurrentHackerOneOpportunityReader.authenticate)


def _native_authenticated_grant_reader(reader, authenticator) -> bool:
    """Only the exact native reader authenticates its own returned projection.

    Its full load checks current independent sources and fences its private
    record; authenticate is another identical load/equality check. Never infer
    authentication for wrappers, subclasses, mixed stores or custom callbacks.
    Initial and final full reads remain mandatory in intake.
    """
    from types import MethodType
    from .scanner_grant_authority import PrivateScannerGrantAuthority
    return (type(reader) is MethodType and type(authenticator) is MethodType
        and type(reader.__self__) is PrivateScannerGrantAuthority
        and authenticator.__self__ is reader.__self__
        and reader.__func__ is PrivateScannerGrantAuthority.load
        and authenticator.__func__ is PrivateScannerGrantAuthority.authenticate)


def intake_scanner_job(
    *, owner_id: str, platform: str, program_id: str, target_url: str,
    load_current_opportunity: Callable[[str, str, str, str],
                                       CurrentProgramOpportunity | None],
    authenticate_opportunity: Callable[[CurrentProgramOpportunity], bool],
    load_trusted_scanner_grant: Callable[[str, str, str, str],
                                        TrustedScannerGrant | None],
    authenticate_grant: Callable[[TrustedScannerGrant], bool],
    now: datetime | None = None,
) -> ScannerIntakeHandoff | ScannerIntakeHold:
    """Return one exact planning handoff or a typed hold, without any I/O here.

    Readers/authenticators must consult independent current protected records,
    not infer grants from the platform listing or this module's dataclasses.
    A ready result is not permission to execute; every runtime stage must
    independently revalidate the source records and apply its own gates.
    """
    current = datetime.now(timezone.utc) if now is None else now
    if (not _id(owner_id) or type(platform) is not str
            or _PLATFORM.fullmatch(platform) is None or not _id(program_id)
            or not _exact_web_url(target_url)
            or not isinstance(current, datetime) or current.tzinfo is None
            or current.utcoffset() is None):
        return _hold("invalid_intake_identity", owner_id, platform,
                     program_id, target_url)
    if (not callable(load_current_opportunity)
            or not callable(authenticate_opportunity)
            or not callable(load_trusted_scanner_grant)
            or not callable(authenticate_grant)):
        return _hold("trusted_reader_unavailable", owner_id, platform,
                     program_id, target_url)
    moment = int(current.timestamp())
    try:
        opportunity = load_current_opportunity(owner_id, platform, program_id,
                                               target_url)
    except Exception:
        return _hold("opportunity_unavailable", owner_id, platform,
                     program_id, target_url)
    if not _opportunity_shape(opportunity, owner_id=owner_id, platform=platform,
                              program_id=program_id, target_url=target_url):
        return _hold("opportunity_unavailable", owner_id, platform,
                     program_id, target_url)
    try:
        authenticated = (_native_authenticated_opportunity_reader(
            load_current_opportunity, authenticate_opportunity)
            or authenticate_opportunity(opportunity))
    except Exception:
        authenticated = False
    if authenticated is not True:
        return _hold("opportunity_not_authenticated", owner_id, platform,
                     program_id, target_url, opportunity)
    if (not opportunity.current or not opportunity.reviewed_in_scope
            or opportunity.observed_at > moment
            or opportunity.expires_at <= moment):
        return _hold("opportunity_not_current_or_in_scope", owner_id,
                     platform, program_id, target_url, opportunity)
    try:
        grant = load_trusted_scanner_grant(owner_id, platform, program_id,
                                           target_url)
    except Exception:
        grant = None
    if grant is None:
        return _hold("scanner_grant_unavailable", owner_id, platform,
                     program_id, target_url, opportunity)
    try:
        grant_authenticated = (_native_authenticated_grant_reader(
            load_trusted_scanner_grant, authenticate_grant) or authenticate_grant(grant))
    except Exception:
        grant_authenticated = False
    if grant_authenticated is not True:
        return _hold("scanner_grant_not_authenticated", owner_id, platform,
                     program_id, target_url, opportunity)
    if not _grant_matches(grant, opportunity, current):
        return _hold("scanner_grant_mismatch", owner_id, platform,
                     program_id, target_url, opportunity)
    try:
        fresh_opportunity = load_current_opportunity(owner_id, platform,
            program_id, target_url)
        fresh_grant = load_trusted_scanner_grant(owner_id, platform, program_id,
                                                 target_url)
        still_authenticated = (fresh_opportunity == opportunity
            and type(fresh_opportunity) is CurrentProgramOpportunity
            and (_native_authenticated_opportunity_reader(load_current_opportunity,
                authenticate_opportunity) or authenticate_opportunity(fresh_opportunity) is True)
            and fresh_grant == grant
            and type(fresh_grant) is TrustedScannerGrant
            and (_native_authenticated_grant_reader(load_trusted_scanner_grant,
                authenticate_grant) or authenticate_grant(fresh_grant) is True))
    except Exception:
        still_authenticated = False
    if not still_authenticated:
        return _hold("current_record_changed", owner_id, platform, program_id,
                     target_url, opportunity)
    scope = grant.authorization.scopes[0]
    return ScannerIntakeHandoff(owner_id, platform, program_id, target_url,
        grant.http_method, opportunity.review_id,
        opportunity.inventory_context_sha256, opportunity.scope_rules_sha256,
        opportunity.selected_scope_id, opportunity.policy_sha256,
        grant.grant_binding_sha256, _scope_binding(scope), grant.expires_at,
        grant.max_total_requests, grant.scope_max_requests, grant.authorization)
