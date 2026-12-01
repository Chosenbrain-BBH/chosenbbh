"""Package-owned current report/route wiring; no network or submission actions."""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json

from .scanner_current_campaign_reader import CurrentHackerOneCollectorArchiveReader
from .scanner_current_submission import (
    CurrentHackerOneSubmissionPreparer, CurrentProgramPolicyAuthenticator,
    CurrentReportTextReader, build_hackerone_route_source_graph,
)
from .scanner_platform_route_store import RouteLookup
from .scanner_submission_grant_store import GrantLookup


def render_verified_report(handoff, collector, receipt, evidence):
    """Render retained verifier observations, not model-inferred impact claims.

    JSON string escaping keeps evidence in explicit data fields and escapes
    control characters; evidence remains untrusted content. Binary evidence is explicitly encoded, never silently
    replaced or decoded with loss. The caller enforces report size limits.
    """
    observations = {}
    for name, digest_name in (("positive", "positive_evidence_sha256"),
            ("negative_control", "negative_control_sha256"),
            ("impact", "impact_evidence_sha256")):
        raw = getattr(evidence, name)
        if type(raw) is not bytes or hashlib.sha256(raw).hexdigest() != getattr(receipt, digest_name):
            raise ValueError("Evidence preimage differs from independent proof")
        try:
            content, encoding = raw.decode("utf-8"), "utf-8"
        except UnicodeDecodeError:
            content, encoding = base64.b64encode(raw).decode("ascii"), "base64"
        observations[name] = {"encoding": encoding, "content": content,
                              "sha256": getattr(receipt, digest_name)}
    return json.dumps({
        "title": "Independently verified scanner finding",
        "review_status": "Unreviewed draft; owner review required before submission",
        "program_id": receipt.program_id,
        "candidate_id": receipt.candidate_id,
        "tool_report_id": receipt.tool_report_id,
        "verifier_id": receipt.verifier_id,
        "verification_receipt_sha256": receipt.receipt_sha256,
        "collector_sha256": collector["collector_sha256"],
        "handoff_id": handoff["handoff_id"],
        "observations": observations,
    }, sort_keys=True, ensure_ascii=True, indent=2)


@dataclass(frozen=True)
class RuntimeRoutes:
    graph: object
    campaign_reader: object
    report_reader: object
    policy_authenticator: object
    prepare_submission: object
    authenticate_current_sources: object

    @property
    def route_store(self):
        return self.graph.route_store

    @property
    def queue_receipt_store(self):
        return self.graph.queue_receipt_store


def build_runtime_routes(core, *, load_current_job, load_current_plan,
        dispatcher_factory, grant_root, grant_key, queue_receipt_root,
        queue_receipt_key, route_root, clock=None):
    campaign = CurrentHackerOneCollectorArchiveReader(
        core.collector_archive, core.tool_report_store,
        load_current_job, load_current_plan, dispatcher_factory, clock)
    report = CurrentReportTextReader(campaign, render_verified_report, clock)
    policy = CurrentProgramPolicyAuthenticator(campaign,
        core.load_current_program_review, core.authenticate_current_policy)

    def read_origin(lookup):
        return core.origin_store.read_route_origin(lookup,
            now=None if clock is None else clock())

    graph = build_hackerone_route_source_graph(
        campaign_reader=campaign, queue=core.submission_queue,
        grant_root=grant_root, grant_key=grant_key,
        queue_receipt_root=queue_receipt_root,
        queue_receipt_key=queue_receipt_key, route_root=route_root,
        report_reader=report, policy_authenticator=policy,
        read_origin=read_origin, clock=clock)
    preparer = CurrentHackerOneSubmissionPreparer(report, graph.grant_store,
                                                policy, clock)

    def authenticate_current_sources(draft, now):
        """Reauthenticate the unique current route, proof, report and policy.

        A draft has no job ID. Resolve it through the bounded authenticated
        owner route index, never by trusting a draft hash as source authority.
        """
        try:
            if type(draft) is not dict:
                return False
            matching = []
            offset = 0
            while True:
                page, more = graph.route_store.list_current(
                    owner_id=draft["owner_id"], limit=100, offset=offset, now=now)
                matching.extend(route for route in page
                    if route["queue_id"] == draft["queue_id"])
                if not more:
                    break
                offset += 100
                if offset > 512:
                    return False
            if len(matching) != 1:
                return False
            route = matching[0]
            lookup = RouteLookup(*(route[name] for name in (
                "owner_id", "program_id", "job_id", "queue_id",
                "handoff_id", "collector_sha256")))
            grant_lookup = GrantLookup(lookup.owner_id, lookup.program_id,
                lookup.handoff_id, lookup.collector_sha256,
                lookup.job_id, lookup.queue_id)
            verified, text = report.read_verified(grant_lookup)
            job = load_current_job(lookup, now)
            review = policy.review_for_job(job, now)
            receipt = verified.receipt
            expected = {
                "owner_id": lookup.owner_id, "program_id": lookup.program_id,
                "queue_id": lookup.queue_id, "handoff_id": lookup.handoff_id,
                "collector_sha256": lookup.collector_sha256,
                "authorization_id": receipt.authorization_id,
                "policy_sha256": receipt.policy_sha256,
                "candidate_id": receipt.candidate_id,
                "verification_receipt_sha256": receipt.receipt_sha256,
                "verification_attestation_sha256": receipt.verifier_attestation_sha256,
                "policy_review_receipt_sha256": review.review_receipt_sha256,
                "scope_kind": review.scope.kind, "scope_target": review.scope.target,
                "unreviewed_report_text": text,
                "report_content_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            }
            from .scanner_campaign_plan import _scope_binding
            expected["scope_binding_sha256"] = _scope_binding(review.scope)
            for name in ("positive_evidence_sha256", "negative_control_sha256",
                         "impact_evidence_sha256"):
                expected[name] = getattr(receipt, name)
            return (all(draft.get(name) == value for name, value in expected.items())
                and graph.route_store.load(route["route_id"],
                    owner_id=lookup.owner_id, now=now) == route)
        except Exception:
            return False

    return RuntimeRoutes(graph, campaign, report, policy, preparer,
                         authenticate_current_sources)
