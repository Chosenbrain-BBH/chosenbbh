"""Bounded, evidence-linked security focus from a current program policy.

This is an offline planning projection, not a scanner grant.  It extracts only
explicitly labelled policy lists and retained exclusion text.  Every reported
phrase is an exact span of an independently authenticated current source;
unlabelled prose is not promoted into a requested vulnerability category.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Callable

from .scanner_job_intake import (
    CurrentProgramOpportunity, _id, _opportunity_shape, _PLATFORM,
)


_HEX = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_BULLET = re.compile(r"^\s*(?:[-*]\s+|[0-9]{1,2}[.)]\s+)(?P<topic>\S.*?\S|\S)\s*$")
_HEADING = re.compile(
    r"^\s*(?P<label>"
    r"(?:we (?:want(?: you)? to test|are interested in)|please (?:test|look for|focus on))"
    r"|(?:(?:requested|eligible|rewardable|accepted|in[- ]scope|out[- ]of[- ]scope|excluded|non[- ]qualifying|not eligible|not accepted|possible|suggested)\s+(?:vulnerabilities|security issues|findings))"
    r"|(?:do not test|do not report)"
    r")\s*:\s*(?P<topic>.*?)\s*$", re.IGNORECASE)
_UNCERTAIN = re.compile(
    r"\b(?:maybe|possibly|possible|might|could|unless|except|depending|"
    r"conditional|not|no|never|without)\b", re.IGNORECASE)
_NEGATIVE = re.compile(
    r"^(?:out[- ]of[- ]scope|excluded|non[- ]qualifying|not eligible|"
    r"not accepted|do not test|do not report)", re.IGNORECASE)
_UNKNOWN = re.compile(r"^(?:possible|suggested)", re.IGNORECASE)
_EXCLUSION_CONTRADICTION = re.compile(
    r"\b(?:not excluded|not out[- ]of[- ]scope|do not exclude|"
    r"no exclusions?|no issues|no restrictions?)\b", re.IGNORECASE)

MAX_EXCLUSIONS = 100
MAX_ITEMS = 128
MAX_TOPIC_CHARS = 512


class PolicyFocusHeld(ValueError):
    """The source is stale, untrusted, over bounds, or not an exact match."""


@dataclass(frozen=True)
class PolicyFocusSource:
    """Full retained text with its structural scope/exclusion provenance.

    ``kind`` is policy, scope_instruction, or program_exclusion.  The policy
    source uses disposition ``policy``; the selected instruction must be
    ``in_scope``; an exclusion must be ``out_of_scope``.  A caller must still
    authenticate the complete tuple against current protected records.
    """

    kind: str
    source_id: str
    scope_id: str | None
    disposition: str
    text: str
    sha256: str


@dataclass(frozen=True)
class PolicyFocusEvidence:
    source_id: str
    source_kind: str
    scope_id: str | None
    source_disposition: str
    source_sha256: str
    start: int
    end: int
    quote: str


@dataclass(frozen=True)
class PolicyFocusItem:
    """A verbatim phrase; status describes the policy, not a vulnerability."""

    topic: str
    status: str  # requested | excluded | unknown
    evidence: tuple[PolicyFocusEvidence, ...]


@dataclass(frozen=True)
class PolicyFocusProjection:
    owner_id: str
    platform: str
    program_id: str
    review_id: str
    selected_scope_id: str
    target_url: str
    policy_sha256: str
    inventory_context_sha256: str
    scope_rules_sha256: str
    source_bundle_sha256: str
    requested: tuple[PolicyFocusItem, ...]
    excluded: tuple[PolicyFocusItem, ...]
    unknown: tuple[PolicyFocusItem, ...]
    unclassified_nonempty_lines: int
    planning_only: bool = True


def _source_shape(value: object, opportunity: CurrentProgramOpportunity) -> bool:
    if (type(value) is not PolicyFocusSource or type(value.kind) is not str
            or type(value.source_id) is not str
            or _ID.fullmatch(value.source_id) is None
            or type(value.sha256) is not str
            or _HEX.fullmatch(value.sha256) is None
            or type(value.text) is not str):
        return False
    try:
        if hashlib.sha256(value.text.encode("utf-8")).hexdigest() != value.sha256:
            return False
    except UnicodeEncodeError:
        return False
    if value.kind == "policy":
        return (value.scope_id is None and value.disposition == "policy"
                and bool(value.text.strip()) and len(value.text) <= 262144
                and value.sha256 == opportunity.policy_sha256)
    if value.kind == "scope_instruction":
        return (value.scope_id == opportunity.selected_scope_id
                and value.disposition == "in_scope"
                and len(value.text) <= 4000)
    if value.kind == "program_exclusion":
        return (value.scope_id is None and value.disposition == "out_of_scope"
                and bool(value.text.strip()) and len(value.text) <= 2000)
    return False


def _lines(text: str):
    position = 0
    for raw in text.splitlines(keepends=True):
        line = raw.rstrip("\r\n")
        yield position, line
        position += len(raw)


def _evidence(source: PolicyFocusSource, start: int, end: int
              ) -> PolicyFocusEvidence:
    quote = source.text[start:end]
    if (not quote or len(quote) > MAX_TOPIC_CHARS
            or quote != quote.strip() or "\n" in quote or "\r" in quote
            or "\x00" in quote):
        raise PolicyFocusHeld("Unbounded or non-exact focus span")
    return PolicyFocusEvidence(source.source_id, source.kind, source.scope_id,
        source.disposition, source.sha256, start, end, quote)


def _status(label: str, topic: str) -> str:
    if _UNKNOWN.match(label) or _UNCERTAIN.search(topic):
        return "unknown"
    return "excluded" if _NEGATIVE.match(label) else "requested"


def _extract(source: PolicyFocusSource):
    items = []
    unclassified = 0
    section = None
    for line_start, line in _lines(source.text):
        if not line.strip():
            section = None
            continue
        if source.kind == "program_exclusion":
            bullet = _BULLET.match(line)
            start = bullet.start("topic") if bullet else len(line) - len(line.lstrip())
            end = bullet.end("topic") if bullet else len(line.rstrip())
            topic = line[start:end]
            if topic:
                status = ("unknown" if _EXCLUSION_CONTRADICTION.search(topic)
                          else "excluded")
                items.append((status, _evidence(source, line_start + start,
                                                 line_start + end)))
            continue
        heading = _HEADING.match(line)
        if heading:
            section = heading.group("label")
            topic = heading.group("topic")
            if topic:
                start, end = heading.span("topic")
                items.append((_status(section, topic), _evidence(source,
                    line_start + start, line_start + end)))
            continue
        bullet = _BULLET.match(line)
        if section and bullet:
            start, end = bullet.span("topic")
            topic = line[start:end]
            items.append((_status(section, topic), _evidence(source,
                line_start + start, line_start + end)))
            continue
        section = None
        unclassified += 1
    return items, unclassified


def project_policy_focus(
    opportunity: CurrentProgramOpportunity,
    sources: tuple[PolicyFocusSource, ...], *,
    authenticate_opportunity: Callable[[CurrentProgramOpportunity], bool],
    authenticate_current_sources: Callable[[CurrentProgramOpportunity,
                                           tuple[PolicyFocusSource, ...]], bool],
    now: datetime | None = None,
) -> PolicyFocusProjection:
    """Project only explicit, source-quoted topics from a current program.

    Both authenticators must re-read independent protected current records.
    Merely constructing either dataclass is no proof of currentness.  The
    projection is informational; it never permits a tool, target request, or
    submission, and silent policy prose remains unclassified.
    """
    current = datetime.now(timezone.utc) if now is None else now
    if (type(opportunity) is not CurrentProgramOpportunity
            or not _id(opportunity.owner_id)
            or not _id(opportunity.program_id)
            or type(opportunity.platform) is not str
            or _PLATFORM.fullmatch(opportunity.platform) is None
            or not _opportunity_shape(opportunity,
                owner_id=opportunity.owner_id, platform=opportunity.platform,
                program_id=opportunity.program_id,
                target_url=opportunity.target_url)
            or not opportunity.current or not opportunity.reviewed_in_scope
            or type(current) is not datetime or current.tzinfo is None
            or current.utcoffset() is None
            or not opportunity.observed_at <= int(current.timestamp())
                < opportunity.expires_at):
        raise PolicyFocusHeld("Current reviewed opportunity required")
    if (type(sources) is not tuple or not 2 <= len(sources) <= MAX_EXCLUSIONS + 2
            or any(not _source_shape(source, opportunity) for source in sources)
            or len({source.source_id for source in sources}) != len(sources)
            or sum(source.kind == "policy" for source in sources) != 1
            or sum(source.kind == "scope_instruction" for source in sources) != 1):
        raise PolicyFocusHeld("Complete bounded policy and selected scope required")
    if (not callable(authenticate_opportunity)
            or not callable(authenticate_current_sources)):
        raise PolicyFocusHeld("Independent current-source readers required")
    try:
        authentic = (authenticate_opportunity(opportunity) is True
            and authenticate_current_sources(opportunity, sources) is True)
    except Exception:
        authentic = False
    if not authentic:
        raise PolicyFocusHeld("Policy or opportunity not independently authenticated")

    found = []
    unclassified = 0
    for source in sources:
        extracted, count = _extract(source)
        found.extend(extracted)
        unclassified += count
        if len(found) > MAX_ITEMS:
            raise PolicyFocusHeld("Policy focus exceeds bounded item count")
    grouped: dict[str, list[tuple[str, PolicyFocusEvidence]]] = {}
    for status, evidence in found:
        grouped.setdefault(evidence.quote.rstrip(" .;:").casefold(), []).append(
            (status, evidence))
    requested, excluded, unknown = [], [], []
    for evidence_rows in grouped.values():
        statuses = {status for status, _ in evidence_rows}
        status = statuses.pop() if len(statuses) == 1 else "unknown"
        first = evidence_rows[0][1]
        item = PolicyFocusItem(first.quote, status,
                               tuple(evidence for _, evidence in evidence_rows))
        {"requested": requested, "excluded": excluded,
         "unknown": unknown}[status].append(item)
    body = {"owner_id": opportunity.owner_id,
            "platform": opportunity.platform,
            "program_id": opportunity.program_id,
            "review_id": opportunity.review_id,
            "selected_scope_id": opportunity.selected_scope_id,
            "policy_sha256": opportunity.policy_sha256,
            "inventory_context_sha256": opportunity.inventory_context_sha256,
            "scope_rules_sha256": opportunity.scope_rules_sha256,
            "sources": [{"kind": source.kind, "source_id": source.source_id,
                         "scope_id": source.scope_id,
                         "disposition": source.disposition,
                         "sha256": source.sha256} for source in sources]}
    bundle_sha = hashlib.sha256(json.dumps(body, sort_keys=True,
        separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()
    return PolicyFocusProjection(opportunity.owner_id, opportunity.platform,
        opportunity.program_id, opportunity.review_id,
        opportunity.selected_scope_id, opportunity.target_url,
        opportunity.policy_sha256, opportunity.inventory_context_sha256,
        opportunity.scope_rules_sha256, bundle_sha,
        tuple(requested), tuple(excluded), tuple(unknown), unclassified)
