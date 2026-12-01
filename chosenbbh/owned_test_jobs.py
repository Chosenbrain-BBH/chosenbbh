"""Private, exact-scope job list for the owner-provided test assets.

These entries describe requested work; they do not create grants, enqueue work,
or authorize a standalone scanner. A configured owned-test worker must bind
each entry to the scanner's current policy/grant and private report store.
"""

from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
import time


SCHEMA = "chosenbbh-owned-test-jobs-v1"
SOURCE_COMMIT = "22250f4a165dddadc67acaaac56f48563f5e186d"
SOURCE_SHA256 = "333a412be7781191c4a769c7cabc5c911fe3d9fbe5ce886d1dbf6e4034f592d0"
LOCAL_FIXTURE_TARGET = "chosenbbh_local_verifier_fixture"
LOCAL_FIXTURE_SHA256 = "b96cf77787f368812f8832a61b67e99dfa95ea71be1bc6bc8d587dfb38175df1"

_JOB_DEFINITIONS = (
    {
        "id": "owned-amcyberworld-web",
        "name": "AmCyberWorld website",
        "asset_type": "website",
        "target": "https://amcyberworld.com",
        "environment": "production_owner_declared",
        "scope": {
            "exact_origin": "https://amcyberworld.com",
            "exact_host": "amcyberworld.com",
            "paths": ["/"],
            "methods": ["HEAD"],
            "max_requests_per_run": 1,
            "minimum_interval_seconds": 1,
            "follow_redirects": False,
            "send_credentials_or_cookies": False,
            "allowed_checks": ["homepage_response", "security_headers"],
            "excluded": [
                "subdomains", "other hosts", "redirect destinations",
                "authenticated areas", "writes", "port scans", "load tests",
                "secret-file retrieval", "customer or account data",
            ],
        },
    },
    {
        "id": "owned-cnbank-web",
        "name": "CnBank website",
        "asset_type": "website",
        "target": "https://cnbank.netlify.app",
        "environment": "production_owner_declared",
        "scope": {
            "exact_origin": "https://cnbank.netlify.app",
            "exact_host": "cnbank.netlify.app",
            "paths": ["/"],
            "methods": ["HEAD"],
            "max_requests_per_run": 1,
            "minimum_interval_seconds": 1,
            "follow_redirects": False,
            "send_credentials_or_cookies": False,
            "allowed_checks": ["homepage_response", "security_headers"],
            "excluded": [
                "subdomains", "other hosts", "redirect destinations",
                "authenticated areas", "writes", "port scans", "load tests",
                "secret-file retrieval", "customer or account data",
                "Netlify infrastructure",
            ],
        },
    },
    {
        "id": "owned-amcyberworld-passive-web",
        "name": "AmCyberWorld passive homepage review",
        "asset_type": "website",
        "target": "https://amcyberworld.com",
        "environment": "production_owner_declared",
        "scope": {
            "exact_origin": "https://amcyberworld.com",
            "exact_host": "amcyberworld.com",
            "paths": ["/"],
            "methods": ["GET"],
            "max_requests_per_run": 1,
            "minimum_interval_seconds": 2,
            "follow_redirects": False,
            "send_credentials_or_cookies": False,
            "max_response_bytes": 262144,
            "timeout_seconds": 5,
            "allowed_checks": ["homepage_response", "security_headers",
                                "cookie_attributes", "passive_public_html"],
            "excluded": [
                "subdomains", "other hosts", "redirect destinations",
                "authenticated areas", "writes", "port scans", "load tests",
                "secret-file retrieval or use", "customer or account data",
                "linked-resource fetches", "credential validation", "submissions",
            ],
        },
    },
    {
        "id": "owned-cnbank-passive-web",
        "name": "CnBank passive homepage review",
        "asset_type": "website",
        "target": "https://cnbank.netlify.app",
        "environment": "production_owner_declared",
        "scope": {
            "exact_origin": "https://cnbank.netlify.app",
            "exact_host": "cnbank.netlify.app",
            "paths": ["/"],
            "methods": ["GET"],
            "max_requests_per_run": 1,
            "minimum_interval_seconds": 2,
            "follow_redirects": False,
            "send_credentials_or_cookies": False,
            "max_response_bytes": 262144,
            "timeout_seconds": 5,
            "allowed_checks": ["homepage_response", "security_headers",
                                "cookie_attributes", "passive_public_html"],
            "excluded": [
                "subdomains", "other hosts", "redirect destinations",
                "authenticated areas", "writes", "port scans", "load tests",
                "secret-file retrieval or use", "customer or account data",
                "Netlify infrastructure", "linked-resource fetches",
                "credential validation", "submissions",
            ],
        },
    },
    {
        "id": "owned-amcyberworld-source",
        "name": "AmCyberWorld source code",
        "asset_type": "git_repository",
        "target": "https://github.com/theprology/amcyberworld",
        "environment": "pinned_local_source_snapshot",
        "scope": {
            "repository_origin": "https://github.com/theprology/amcyberworld.git",
            "source_commit": SOURCE_COMMIT,
            "checkout_path": ".local/amcyberworld-current-readonly-audit",
            "source_sha256": SOURCE_SHA256,
            "checkout_clean_at_inventory": True,
            "remote_refreshed_for_this_job": False,
            "network_fetch_allowed": False,
            "execute_source_code": False,
            "allowed_checks": [
                "read_only_static_code_analysis",
                "read_only_dependency_manifest_review",
                "redacted_secret-pattern_review",
            ],
            "excluded": [
                "GitHub infrastructure", "other repositories", "source execution",
                "secret-value collection", "publishing changes",
            ],
        },
    },
    {
        "id": "owned-local-verifier-fixture",
        "name": "Offline verifier control fixture",
        "asset_type": "git_repository",
        "target": LOCAL_FIXTURE_TARGET,
        "environment": "local_offline_fixture",
        "scope": {
            "fixture_path": "tests/fixtures/chosenbbh_local_verifier_fixture.json",
            "fixture_sha256": LOCAL_FIXTURE_SHA256,
            "network_fetch_allowed": False,
            "execute_fixture": False,
            "allowed_checks": ["offline_scanner_verifier_collector_roundtrip"],
            "excluded": ["external websites", "platform APIs", "credentials",
                         "report submissions", "financial actions"],
        },
    },
)


def owned_test_job_list(*, worker_status: str = "not_configured",
                        report_store_status: str = "not_configured",
                        latest_runs: Mapping[str, dict] | None = None,
                        available_job_ids: tuple[str, ...] | None = None) -> dict:
    """Return a non-authorizing private status view for the exact owner jobs."""
    if (type(worker_status) is not str
            or worker_status not in {"configured", "not_configured", "unavailable"}):
        worker_status = "unavailable"
    if (type(report_store_status) is not str
            or report_store_status not in {"configured", "not_configured", "unavailable"}):
        report_store_status = "unavailable"
    if worker_status != "configured":
        job_status = "blocked_runtime_configuration"
        reason = "The owned-target scanner worker is not configured."
    elif report_store_status != "configured":
        job_status = "blocked_private_report_store"
        reason = "The private owner report store is not configured."
    else:
        job_status = "awaiting_persisted_exact_scope_grant"
        reason = "No exact per-job scanner grant is recorded."

    valid_ids = {definition["id"] for definition in _JOB_DEFINITIONS}
    if (available_job_ids is not None
            and (type(available_job_ids) is not tuple
                 or len(set(available_job_ids)) != len(available_job_ids)
                 or any(job_id not in valid_ids for job_id in available_job_ids))):
        available_job_ids = ()
    if latest_runs is None:
        latest_runs = {}
    if (not isinstance(latest_runs, Mapping)
            or any(job_id not in valid_ids or type(summary) is not dict
                   for job_id, summary in latest_runs.items())):
        latest_runs = {}

    rows = []
    for definition in _JOB_DEFINITIONS:
        last_run = latest_runs.get(definition["id"])
        row_status, row_reason = job_status, reason
        if (worker_status == "configured" and available_job_ids is not None
                and definition["id"] not in available_job_ids):
            row_status = "blocked_job_adapter_unavailable"
            row_reason = "No validated adapter is registered for this job."
        elif (worker_status == "configured"
                and definition["environment"] == "local_offline_fixture"
                and available_job_ids is not None
                and definition["id"] in available_job_ids):
            row_status = "fixture_ready"
            row_reason = (
                "Synthetic offline verifier fixture only; no external target is contacted.")
        if last_run is not None:
            if last_run.get("status") == "collection_only":
                row_status = "collection_only"
                row_reason = (
                    "Latest bounded run is saved privately; findings are not verified or submitted.")
            elif last_run.get("status") == "failed_or_uncertain":
                row_status = "failed_or_uncertain"
                row_reason = "Latest attempt failed or is uncertain; it was not retried."
        rows.append({
            **deepcopy(definition),
            "status": row_status,
            "status_reason": row_reason,
            "evidence": [],
            "verified_findings": [],
            "latest_run": deepcopy(last_run),
            "report_destination": {
                "visibility": "owner_only",
                "kind": "private_local_evidence_store",
                "status": report_store_status,
            },
        })
    return {
        "schema": SCHEMA,
        "observed_at": int(time.time() * 1000),
        "worker_status": worker_status,
        "report_store_status": report_store_status,
        "live_scans_started": bool(latest_runs),
        "external_submission_enabled": False,
        "jobs": rows,
    }
