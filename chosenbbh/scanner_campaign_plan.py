"""Pure, fail-closed sequencing for reviewed scanner campaigns.

This module plans candidate checks. It never reads an artifact, starts a tool,
reserves a network request, submits a report, or confers execution authority.
The caller must supply persisted, independently verified review and capability
records; a plan cannot replace their run-time checks.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import re
from urllib.parse import urlsplit

from .scanner_security_taxonomy import CATEGORIES, classify_policy_topic


_PHASES = ("web", "domain", "reverse", "source")
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_ARTIFACT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_OPERATION = re.compile(r"[A-Z][A-Z0-9_]{0,31}\Z")
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_CAPTURED_WEB_TOOL = "captured_web_page"
_CAPTURED_WEB_OPERATION = "INSPECT_CAPTURED_PAGE"


class CampaignPlanDenied(ValueError):
    """The purported reviewed scope or capability cannot be safely planned."""


@dataclass(frozen=True)
class ReviewedScope:
    kind: str
    target: str
    allowed_tools: tuple[str, ...]
    allowed_operations: tuple[str, ...]
    max_requests: int = 0
    expected_artifact_sha256: str | None = None


@dataclass(frozen=True)
class ReviewedAuthorization:
    authorization_id: str
    owner_id: str
    policy_sha256: str
    reviewed_at: datetime
    expires_at: datetime
    active: bool
    max_total_requests: int
    scopes: tuple[ReviewedScope, ...]


@dataclass(frozen=True)
class ToolCapability:
    tool_id: str
    kind: str
    version: str
    attestation_sha256: str
    verified: bool
    operations: tuple[str, ...]
    estimated_requests: int = 0
    required_artifacts: tuple[str, ...] = ()
    security_categories: tuple[str, ...] = ()


@dataclass(frozen=True)
class AvailableArtifact:
    artifact_id: str
    kind: str
    sha256: str


@dataclass(frozen=True)
class PlannedStage:
    order: int
    tool_id: str
    kind: str
    target: str | None
    authorization_id: str
    policy_sha256: str
    scope_binding_sha256: str | None
    expected_artifact_sha256: str | None
    tool_attestation_sha256: str
    status: str
    reason: str
    operations: tuple[str, ...]
    estimated_requests: int
    report_id: str
    report_path: str
    owner_id: str
    expires_at: int
    security_focus_sha256: str | None = None
    requested_security_topics: tuple[str, ...] = ()
    excluded_security_topics: tuple[str, ...] = ()
    unknown_security_topics: tuple[str, ...] = ()
    campaign_max_total_requests: int = 0
    security_categories: tuple[str, ...] = ()
    matched_security_topics: tuple[str, ...] = ()

    @property
    def phase(self) -> str:
        return self.kind

    @property
    def runnable(self) -> bool:
        """Planning eligibility only; execution still needs an independent gate."""
        return self.status == "eligible"


@dataclass(frozen=True)
class CampaignPlan:
    authorization_id: str
    policy_sha256: str
    planning_only: bool
    stages: tuple[PlannedStage, ...]
    owner_id: str
    expires_at: int
    uncovered_security_topics: tuple[str, ...] = ()


def _aware(value: object) -> bool:
    return (isinstance(value, datetime) and value.tzinfo is not None
            and value.utcoffset() is not None)


def _exact_host(value: str) -> bool:
    if (type(value) is not str or not 1 <= len(value) <= 253
            or value != value.lower() or value.endswith(".") or "*" in value):
        return False
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        labels = value.split(".")
        return len(labels) >= 2 and all(_DNS_LABEL.fullmatch(label) for label in labels)
    return address.is_global


def _valid_target(scope: ReviewedScope) -> bool:
    value = scope.target
    if type(value) is not str or not value or "*" in value:
        return False
    if scope.kind == "web":
        try:
            parsed = urlsplit(value)
            return (parsed.scheme == "https" and parsed.hostname is not None
                    and _exact_host(parsed.hostname) and parsed.port is None
                    and parsed.netloc in {parsed.hostname, f"[{parsed.hostname}]"}
                    and parsed.username is None and parsed.password is None
                    and not parsed.query and not parsed.fragment
                    and parsed.geturl() == value
                    and re.fullmatch(r"/[A-Za-z0-9._~/-]{0,255}", parsed.path)
                    and "//" not in parsed.path
                    and not any(part in {".", ".."} for part in parsed.path.split("/")))
        except ValueError:
            return False
    if scope.kind == "domain":
        return _exact_host(value)
    return _ARTIFACT_ID.fullmatch(value) is not None


def _operations(values: object) -> bool:
    return (type(values) is tuple and 1 <= len(values) <= 8
            and len(set(values)) == len(values)
            and all(type(value) is str and _OPERATION.fullmatch(value)
                    for value in values))


def _scope_resources(scope: ReviewedScope) -> bool:
    """A captured page consumes no requests but must pin its exact bytes."""
    if scope.kind in {"source", "reverse"}:
        return (scope.max_requests == 0
                and type(scope.expected_artifact_sha256) is str
                and _HEX.fullmatch(scope.expected_artifact_sha256) is not None)
    if scope.kind == "domain":
        return (1 <= scope.max_requests <= 100
                and scope.expected_artifact_sha256 is None)
    captured = _CAPTURED_WEB_TOOL in scope.allowed_tools
    if captured != (_CAPTURED_WEB_OPERATION in scope.allowed_operations):
        return False
    if captured:
        return (type(scope.expected_artifact_sha256) is str
                and _HEX.fullmatch(scope.expected_artifact_sha256) is not None
                and 0 <= scope.max_requests <= 100
                and (scope.max_requests > 0 or
                     (scope.allowed_tools == (_CAPTURED_WEB_TOOL,) and
                      scope.allowed_operations == (_CAPTURED_WEB_OPERATION,))))
    return (1 <= scope.max_requests <= 100
            and scope.expected_artifact_sha256 is None)


def _capability_requests(capability: ToolCapability) -> bool:
    if capability.tool_id == _CAPTURED_WEB_TOOL:
        if capability.kind != "web":
            return False
        return (capability.operations == (_CAPTURED_WEB_OPERATION,)
                and capability.estimated_requests == 0)
    if capability.kind in {"web", "domain"}:
        return 1 <= capability.estimated_requests <= 100
    return capability.estimated_requests == 0


def _validate(authorization: ReviewedAuthorization,
              capabilities: tuple[ToolCapability, ...],
              artifacts: tuple[AvailableArtifact, ...], now: datetime) -> None:
    if (type(authorization) is not ReviewedAuthorization or not _aware(now)
            or not _aware(authorization.reviewed_at)
            or not _aware(authorization.expires_at)
            or authorization.reviewed_at > authorization.expires_at
            or type(authorization.authorization_id) is not str
            or not _ARTIFACT_ID.fullmatch(authorization.authorization_id)
            or type(authorization.owner_id) is not str
            or not _ARTIFACT_ID.fullmatch(authorization.owner_id)
            or type(authorization.policy_sha256) is not str
            or not _HEX.fullmatch(authorization.policy_sha256)
            or type(authorization.active) is not bool
            or type(authorization.max_total_requests) is not int
            or not 0 <= authorization.max_total_requests <= 100
            or type(authorization.scopes) is not tuple
            or len(authorization.scopes) > 100
            or type(capabilities) is not tuple or len(capabilities) > 64
            or type(artifacts) is not tuple or len(artifacts) > 100):
        raise CampaignPlanDenied("Exact finite reviewed campaign inputs required")
    seen_scopes = set()
    for scope in authorization.scopes:
        if (type(scope) is not ReviewedScope or scope.kind not in _PHASES
                or not _valid_target(scope) or not _operations(scope.allowed_operations)
                or type(scope.allowed_tools) is not tuple
                or not 1 <= len(scope.allowed_tools) <= 64
                or len(set(scope.allowed_tools)) != len(scope.allowed_tools)
                or any(type(tool) is not str or not _ID.fullmatch(tool)
                       for tool in scope.allowed_tools)
                or type(scope.max_requests) is not int
                or not _scope_resources(scope)):
            raise CampaignPlanDenied("Unknown or broadened reviewed scope")
        identity = (scope.kind, scope.target)
        if identity in seen_scopes:
            raise CampaignPlanDenied("Duplicate reviewed scope")
        seen_scopes.add(identity)
    seen_tools = set()
    for capability in capabilities:
        if (type(capability) is not ToolCapability or capability.kind not in _PHASES
                or type(capability.tool_id) is not str
                or not _ID.fullmatch(capability.tool_id)
                or capability.tool_id in seen_tools
                or type(capability.version) is not str
                or not 1 <= len(capability.version) <= 40
                or any(ord(char) < 33 or ord(char) > 126 for char in capability.version)
                or type(capability.attestation_sha256) is not str
                or not _HEX.fullmatch(capability.attestation_sha256)
                or type(capability.verified) is not bool
                or not _operations(capability.operations)
                or type(capability.estimated_requests) is not int
                or not _capability_requests(capability)
                or type(capability.required_artifacts) is not tuple
                or len(capability.required_artifacts) > 8
                or len(set(capability.required_artifacts)) != len(capability.required_artifacts)
                or any(type(item) is not str or not _ARTIFACT_ID.fullmatch(item)
                       for item in capability.required_artifacts)
                or type(capability.security_categories) is not tuple
                or len(capability.security_categories) > len(CATEGORIES)
                or tuple(sorted(set(capability.security_categories))) !=
                   capability.security_categories
                or any(type(item) is not str or item not in CATEGORIES
                       for item in capability.security_categories)):
            raise CampaignPlanDenied("Unknown or unbounded tool capability")
        seen_tools.add(capability.tool_id)
    seen_artifacts = set()
    for artifact in artifacts:
        if (type(artifact) is not AvailableArtifact
                or type(artifact.artifact_id) is not str
                or not _ARTIFACT_ID.fullmatch(artifact.artifact_id)
                or artifact.artifact_id in seen_artifacts
                or artifact.kind not in {"source", "reverse", "support"}
                or type(artifact.sha256) is not str
                or not _HEX.fullmatch(artifact.sha256)):
            raise CampaignPlanDenied("Invalid available artifact identity")
        seen_artifacts.add(artifact.artifact_id)


def _scope_binding(scope: ReviewedScope | None) -> str | None:
    if scope is None:
        return None
    identity = {"kind": scope.kind, "target": scope.target,
                "allowed_tools": scope.allowed_tools,
                "allowed_operations": scope.allowed_operations,
                "max_requests": scope.max_requests,
                "expected_artifact_sha256": scope.expected_artifact_sha256}
    return hashlib.sha256(json.dumps(identity, sort_keys=True,
        separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()


def _security_focus(value: object, authorization: ReviewedAuthorization,
                    security_focus_program_id: str | None = None
                    ) -> tuple[str | None, tuple[str, ...],
                               tuple[str, ...], tuple[str, ...]]:
    """Validate and bind policy-derived requested and excluded topics."""
    if value is None:
        return None, (), (), ()
    from .scanner_policy_focus import PolicyFocusItem, PolicyFocusProjection

    if (type(value) is not PolicyFocusProjection
            or value.planning_only is not True
            or value.owner_id != authorization.owner_id
            or value.policy_sha256 != authorization.policy_sha256
            or type(value.program_id) is not str
            or not _ARTIFACT_ID.fullmatch(value.program_id)
            or type(value.review_id) is not str
            or not _ARTIFACT_ID.fullmatch(value.review_id)
            or type(value.selected_scope_id) is not str
            or not _ARTIFACT_ID.fullmatch(value.selected_scope_id)
            or type(value.target_url) is not str
            or not _valid_target(ReviewedScope("web", value.target_url,
                ("captured_web_page",), ("INSPECT_CAPTURED_PAGE",)))
            or (security_focus_program_id is None
                and not any(scope.kind == "web"
                            and scope.target == value.target_url
                            for scope in authorization.scopes))
            or (security_focus_program_id is not None
                and (type(security_focus_program_id) is not str
                     or not _ARTIFACT_ID.fullmatch(security_focus_program_id)
                     or value.program_id != security_focus_program_id
                     or not any(scope.kind in {"source", "reverse"}
                                for scope in authorization.scopes)))
            or any(type(item) is not str or not _HEX.fullmatch(item) for item in (
                value.policy_sha256, value.inventory_context_sha256,
                value.scope_rules_sha256, value.source_bundle_sha256))
            or type(value.unclassified_nonempty_lines) is not int
            or not 0 <= value.unclassified_nonempty_lines <= 10000):
        raise CampaignPlanDenied("Current exact policy focus required")

    groups = []
    for field, expected_status in (("requested", "requested"),
                                   ("excluded", "excluded"),
                                   ("unknown", "unknown")):
        items = getattr(value, field)
        if type(items) is not tuple or len(items) > 128:
            raise CampaignPlanDenied("Bounded policy focus groups required")
        topics = []
        for item in items:
            if (type(item) is not PolicyFocusItem
                    or item.status != expected_status
                    or type(item.topic) is not str
                    or not 1 <= len(item.topic) <= 512
                    or item.topic != item.topic.strip()
                    or any(ord(char) < 32 for char in item.topic)
                    or type(item.evidence) is not tuple
                    or not 1 <= len(item.evidence) <= 128):
                raise CampaignPlanDenied("Exact source-backed policy topic required")
            topics.append(item.topic)
        if len({topic.casefold() for topic in topics}) != len(topics):
            raise CampaignPlanDenied("Duplicate policy focus topic")
        groups.append(tuple(topics))
    focus_sha256 = hashlib.sha256(json.dumps(asdict(value), sort_keys=True,
        separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()).hexdigest()
    return focus_sha256, groups[0], groups[1], groups[2]


def _report_slot(authorization: ReviewedAuthorization, capability: ToolCapability,
                 scope: ReviewedScope | None,
                 security_focus_sha256: str | None,
                 matched_security_topics: tuple[str, ...]) -> tuple[str, str]:
    identity = {"authorization_id": authorization.authorization_id,
                "owner_id": authorization.owner_id,
                "expires_at": int(authorization.expires_at.timestamp()),
                "max_total_requests": authorization.max_total_requests,
                "policy_sha256": authorization.policy_sha256,
                "tool_id": capability.tool_id, "kind": capability.kind,
                "tool_attestation_sha256": capability.attestation_sha256,
                "security_categories": capability.security_categories,
                "matched_security_topics": matched_security_topics,
                "scope_binding_sha256": _scope_binding(scope),
                "security_focus_sha256": security_focus_sha256,
                "operations": capability.operations,
                "estimated_requests": capability.estimated_requests}
    digest = hashlib.sha256(json.dumps(identity, sort_keys=True,
        separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
    return digest, f"planned-reports/{capability.tool_id}/{digest}.json"


def plan_campaign(authorization: ReviewedAuthorization,
                  capabilities: tuple[ToolCapability, ...],
                  artifacts: tuple[AvailableArtifact, ...], *,
                  security_focus: object | None = None,
                  security_focus_program_id: str | None = None,
                  now: datetime | None = None) -> CampaignPlan:
    """Order permitted candidates; never infer permission from a tool result."""
    current = datetime.now(timezone.utc) if now is None else now
    _validate(authorization, capabilities, artifacts, current)
    if security_focus_program_id is not None and security_focus is None:
        raise CampaignPlanDenied("Program binding requires a current policy focus")
    focus_sha256, requested_topics, excluded_topics, unknown_topics = \
        _security_focus(security_focus, authorization,
                        security_focus_program_id)
    available = {item.artifact_id: item for item in artifacts}
    remaining_total = authorization.max_total_requests
    remaining_scope = {(item.kind, item.target): item.max_requests
                       for item in authorization.scopes}
    blocked_categories = frozenset().union(*(
        classify_policy_topic(topic)
        for topic in (*excluded_topics, *unknown_topics)))
    stages = []
    for capability in sorted(capabilities, key=lambda item: (
            _PHASES.index(item.kind), item.tool_id)):
        targets = sorted((item for item in authorization.scopes
                          if item.kind == capability.kind), key=lambda item: item.target)
        for scope in targets or [None]:
            target = None if scope is None else scope.target
            matched_topics = tuple(topic for topic in requested_topics
                if classify_policy_topic(topic) &
                   frozenset(capability.security_categories))
            if scope is None:
                status, reason = "skipped", "scope_not_granted"
            elif capability.tool_id not in scope.allowed_tools:
                status, reason = "skipped", "tool_not_authorized_for_scope"
            elif not set(capability.operations).issubset(scope.allowed_operations):
                status, reason = "skipped", "operation_not_authorized_for_scope"
            elif not authorization.active:
                status, reason = "held", "authorization_inactive"
            elif not authorization.reviewed_at <= current < authorization.expires_at:
                status, reason = "held", "review_or_policy_expired"
            elif not capability.verified:
                status, reason = "held", "tool_capability_unverified"
            elif any(item not in available for item in capability.required_artifacts):
                status, reason = "held", "required_artifact_unavailable"
            elif (scope.kind in {"source", "reverse"}
                  and (scope.target not in available
                       or available[scope.target].kind != scope.kind
                       or available[scope.target].sha256 !=
                          scope.expected_artifact_sha256)):
                status, reason = "held", "scoped_artifact_unavailable_or_changed"
            elif requested_topics and (not matched_topics
                    or not capability.security_categories
                    or blocked_categories.intersection(capability.security_categories)):
                status, reason = "skipped", "no_supported_security_focus"
            elif not requested_topics and (excluded_topics or unknown_topics) and (
                    not capability.security_categories
                    or blocked_categories.intersection(capability.security_categories)):
                status, reason = "skipped", "no_supported_security_focus"
            elif (scope.kind in {"web", "domain"}
                  and (capability.estimated_requests > remaining_total
                       or capability.estimated_requests >
                          remaining_scope[(scope.kind, scope.target)])):
                status, reason = "held", "request_budget_unavailable"
            else:
                status, reason = "eligible", "within_reviewed_scope"
                if scope.kind in {"web", "domain"}:
                    remaining_total -= capability.estimated_requests
                    remaining_scope[(scope.kind, scope.target)] -= capability.estimated_requests
            report_id, report_path = _report_slot(authorization, capability,
                scope, focus_sha256, matched_topics)
            stages.append(PlannedStage(len(stages) + 1, capability.tool_id,
                capability.kind, target, authorization.authorization_id,
                authorization.policy_sha256, _scope_binding(scope),
                None if scope is None else scope.expected_artifact_sha256,
                capability.attestation_sha256, status, reason,
                capability.operations, capability.estimated_requests,
                report_id, report_path, authorization.owner_id,
                int(authorization.expires_at.timestamp()), focus_sha256,
                requested_topics, excluded_topics, unknown_topics,
                authorization.max_total_requests,
                capability.security_categories, matched_topics))
    covered_topics = {topic for stage in stages
                      if stage.status == "eligible"
                      for topic in stage.matched_security_topics}
    uncovered_topics = tuple(topic for topic in requested_topics
                             if topic not in covered_topics)
    return CampaignPlan(authorization.authorization_id,
                        authorization.policy_sha256, True, tuple(stages),
                        authorization.owner_id,
                        int(authorization.expires_at.timestamp()),
                        uncovered_topics)
