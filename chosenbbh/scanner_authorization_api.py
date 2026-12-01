"""Owner-only API for recording current HackerOne scan authority.

The routes bind approvals to the current retained program and exact scoped
asset through the two protected stores. They neither execute tools nor submit
reports; the worker reauthenticates both approvals immediately before use.
"""

from __future__ import annotations

from typing import Optional

from fastapi import Depends, FastAPI, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, StrictBool

from .accounts import digest
from .scanner_grant_authority import (
    PrivateScannerGrantAuthority, ScannerGrantAuthorityHeld,
)
from .scanner_hackerone_method_review_store import (
    HackerOneMethodReviewHeld, PrivateHackerOneMethodReviewStore,
)
from .scanner_hackerone_opportunity import read_current_hackerone_opportunity
from .scanner_job_intake import CurrentProgramOpportunity, _exact_web_url
from .opportunity_review import OpportunityReview
from .hackerone_discovery import _identifier


_SHA = r"^[0-9a-f]{64}$"
_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}


class _Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class MethodReviewInput(_Input):
    program_id: str = Field(min_length=1, max_length=128)
    target_url: str = Field(min_length=1, max_length=2048)
    selected_scope_id: str = Field(min_length=1, max_length=128)
    reviewed_methods: list[str] = Field(min_length=1, max_length=7)
    expires_at: int = Field(strict=True, gt=0)
    core_platform_restrictions_reviewed: StrictBool
    scope_and_exclusions_reviewed: StrictBool


class ScannerGrantInput(_Input):
    program_id: str = Field(min_length=1, max_length=128)
    target_url: str = Field(min_length=1, max_length=2048)
    http_method: str = Field(min_length=3, max_length=10)
    allowed_tools: list[str] = Field(min_length=1, max_length=64)
    allowed_operations: list[str] = Field(min_length=1, max_length=64)
    max_total_requests: int = Field(strict=True, ge=0, le=1000)
    scope_max_requests: int = Field(strict=True, ge=0, le=1000)
    expires_at: int = Field(strict=True, gt=0)
    expected_artifact_sha256: Optional[str] = Field(default=None, pattern=_SHA)
    testing_authorized: StrictBool
    scope_and_exclusions_reviewed: StrictBool


class ScannerAuthorizationIdentityInput(_Input):
    program_id: str = Field(min_length=1, max_length=128)
    target_url: str = Field(min_length=1, max_length=2048)


def _owner(user: object) -> dict:
    if type(user) is not dict or user.get("role") != "owner":
        raise HTTPException(403, "Owner authorization required")
    return user


def install_routes(app: FastAPI, engine, actor, token,
                   method_review_store: PrivateHackerOneMethodReviewStore | None,
                   grant_authority: PrivateScannerGrantAuthority | None) -> None:
    if method_review_store is None and grant_authority is None:
        return
    if (type(method_review_store) is not PrivateHackerOneMethodReviewStore
            or method_review_store.engine is not engine
            or type(grant_authority) is not PrivateScannerGrantAuthority
            or grant_authority.engine is not engine
            or grant_authority.method_review_store is not method_review_store
            or not callable(actor) or not callable(token)):
        raise ValueError("Current method-review and scanner-grant stores required")

    @app.get("/scanner/authorizations/context")
    def authorization_context(
        program_id: str = Query(min_length=1, max_length=128),
        target_url: str = Query(min_length=1, max_length=2048),
        user=Depends(actor),
    ):
        """Show the owner's current approval state without creating authority.

        The requested URL is a lookup coordinate only. It is identified as a
        reviewed target only after the independently protected method record
        and current complete program review have both been authenticated.
        """
        owner = _owner(user)
        try:
            _identifier(program_id)
        except (TypeError, ValueError):
            raise HTTPException(422, "Exact HackerOne program required") from None
        if not _exact_web_url(target_url):
            raise HTTPException(422, "Exact HTTPS target URL required")
        try:
            planning = OpportunityReview(engine).status(owner, program_id)
            method = method_review_store.load(owner["id"], "hackerone",
                                              program_id, target_url)
            if method is None:
                return {
                    "profile": "hackerone_scanner_authorization_context_v1",
                    "program_id": program_id, "target_url": target_url,
                    "status": ("awaiting_method_review"
                               if planning["status"] == "reviewed_for_planning"
                               else "awaiting_program_review"),
                    "planning_review": planning,
                    "method_review": None, "testing_grant": None,
                    "target_reviewed": False,
                    "testing_authorized": False,
                    "external_requests_performed": False,
                }
            opportunity = read_current_hackerone_opportunity(
                engine, owner, program_id, target_url,
                load_trusted_method_review=method_review_store.load,
                authenticate_trusted_method_review=method_review_store.authenticate)
            if type(opportunity) is not CurrentProgramOpportunity:
                raise HackerOneMethodReviewHeld("Current exact opportunity unavailable")
            grant = grant_authority.load(owner["id"], "hackerone",
                                         program_id, target_url)
        except (HackerOneMethodReviewHeld, ScannerGrantAuthorityHeld,
                ValueError, KeyError):
            raise HTTPException(409, "Current authorization context unavailable") from None
        return {
            "profile": "hackerone_scanner_authorization_context_v1",
            "program_id": opportunity.program_id,
            "target_url": opportunity.target_url,
            "status": "testing_granted" if grant is not None else "method_reviewed",
            "planning_review": planning,
            "method_review": {
                "review_id": method.review_id,
                "selected_scope_id": method.selected_scope_id,
                "reviewed_methods": list(method.reviewed_methods),
                "inventory_context_sha256": method.inventory_context_sha256,
                "scope_rules_sha256": method.scope_rules_sha256,
                "exclusion_context_sha256": method.exclusion_context_sha256,
                "policy_sha256": method.policy_sha256,
                "expires_at": method.expires_at,
            },
            "target_reviewed": True,
            "testing_grant": None if grant is None else {
                "authorization_id": grant.authorization.authorization_id,
                "http_method": grant.http_method,
                "allowed_tools": list(grant.allowed_tools),
                "allowed_operations": list(grant.allowed_operations),
                "max_total_requests": grant.max_total_requests,
                "scope_max_requests": grant.scope_max_requests,
                "expires_at": grant.expires_at,
                "grant_binding_sha256": grant.grant_binding_sha256,
            },
            "testing_authorized": grant is not None,
            "external_requests_performed": False,
        }

    @app.post("/scanner/authorizations/method-review", status_code=201)
    def approve_method_review(body: MethodReviewInput,
                              user=Depends(actor), access_token=Depends(token)):
        owner = _owner(user)
        if (len(set(body.reviewed_methods)) != len(body.reviewed_methods)
                or any(method not in _METHODS for method in body.reviewed_methods)):
            raise HTTPException(422, "Bounded reviewed HTTP methods required")
        try:
            review = method_review_store.approve(
                owner["id"], owner["id"], digest(access_token),
                body.program_id, body.target_url, body.selected_scope_id,
                tuple(body.reviewed_methods), body.expires_at,
                core_platform_restrictions_reviewed=(
                    body.core_platform_restrictions_reviewed is True),
                scope_and_exclusions_reviewed=(
                    body.scope_and_exclusions_reviewed is True))
        except HackerOneMethodReviewHeld:
            raise HTTPException(
                409, "Current complete policy review or exact in-scope asset unavailable") from None
        return {
            "profile": "hackerone_scanner_method_review_api_v1",
            "status": "approved",
            "program_id": review.program_id,
            "target_url": review.target_url,
            "selected_scope_id": review.selected_scope_id,
            "reviewed_methods": list(review.reviewed_methods),
            "expires_at": review.expires_at,
            "testing_authorized": False,
        }

    @app.post("/scanner/authorizations/testing-grant", status_code=201)
    def issue_testing_grant(body: ScannerGrantInput,
                            user=Depends(actor), access_token=Depends(token)):
        owner = _owner(user)
        if (body.http_method not in _METHODS
                or len(set(body.allowed_tools)) != len(body.allowed_tools)
                or len(set(body.allowed_operations)) != len(body.allowed_operations)
                or body.scope_max_requests > body.max_total_requests):
            raise HTTPException(422, "Exact method and bounded unique scanner scope required")
        try:
            grant = grant_authority.issue(
                owner["id"], owner["id"], digest(access_token),
                body.program_id, body.target_url,
                http_method=body.http_method,
                allowed_tools=tuple(body.allowed_tools),
                allowed_operations=tuple(body.allowed_operations),
                max_total_requests=body.max_total_requests,
                scope_max_requests=body.scope_max_requests,
                expires_at=body.expires_at,
                expected_artifact_sha256=body.expected_artifact_sha256,
                testing_authorized=(body.testing_authorized is True),
                scope_and_exclusions_reviewed=(
                    body.scope_and_exclusions_reviewed is True))
        except ScannerGrantAuthorityHeld:
            raise HTTPException(
                409, "Current method review, exact asset or explicit scan authority unavailable") from None
        return {
            "profile": "hackerone_scanner_testing_grant_api_v1",
            "status": "approved",
            "program_id": grant.program_id,
            "target_url": grant.target_url,
            "http_method": grant.http_method,
            "allowed_tools": list(grant.allowed_tools),
            "allowed_operations": list(grant.allowed_operations),
            "max_total_requests": grant.max_total_requests,
            "scope_max_requests": grant.scope_max_requests,
            "authorization_id": grant.authorization.authorization_id,
            "expires_at": grant.expires_at,
        }

    @app.post("/scanner/authorizations/method-review/revoke", status_code=204)
    def revoke_method_review(body: ScannerAuthorizationIdentityInput,
                             user=Depends(actor), access_token=Depends(token)):
        owner = _owner(user)
        try:
            method_review_store.revoke(owner["id"], owner["id"],
                digest(access_token), body.program_id, body.target_url)
        except HackerOneMethodReviewHeld:
            raise HTTPException(404, "Current method review unavailable") from None

    @app.post("/scanner/authorizations/testing-grant/revoke", status_code=204)
    def revoke_testing_grant(body: ScannerAuthorizationIdentityInput,
                             user=Depends(actor), access_token=Depends(token)):
        owner = _owner(user)
        try:
            grant_authority.revoke(owner["id"], owner["id"],
                digest(access_token), body.program_id, body.target_url)
        except ScannerGrantAuthorityHeld:
            raise HTTPException(404, "Current testing grant unavailable") from None
