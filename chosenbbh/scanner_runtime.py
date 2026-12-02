"""Trusted assembly for the persisted HackerOne scanner workflow.

The repository owns the service wiring; a deployment-owned provider supplies
the current policy readers, verifier adapters, scanner runners and protected
keys/credentials.  This module deliberately has no demo defaults: absent or
invalid trusted configuration prevents both workers from starting.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
import re
from collections.abc import Callable, Mapping
from pathlib import Path


_BUILTIN_COMPONENTS_MODULE = "chosenbbh.scanner_runtime_components"


class ScannerRuntimeConfigurationError(ValueError):
    """A trusted runtime provider or its exact component contract is absent."""

    def __init__(self, message: str, *, missing_bindings=()):
        super().__init__(message)
        self.missing_bindings = tuple(missing_bindings)


@dataclass(frozen=True)
class ScannerRuntimeComponents:
    """Deployment-owned dependencies used to assemble the worker graph.

    The job-worker arguments contain the current grant/method stores, policy
    readers, tool runners, verifier-dispatcher factory and offline workflow
    services.  Shared route/projector/queue dependencies are supplied
    separately here so the builder can force them to be the same instances.
    """

    owner_actor: dict
    route_store: object
    submission_queue: object
    draft_root: Path
    authenticate_current_sources: Callable
    authenticate_completed_job: Callable
    approval_root: Path
    approval_key: bytes
    submission_credentials: dict
    job_worker_arguments: dict
    scanner_job_poll_seconds: int = 60
    scanner_submission_poll_seconds: int = 30
    owned_test_job_dispatcher: object | None = None


@dataclass(frozen=True)
class ScannerReviewComponents:
    """Current-source readers for owner review, without execution services."""

    owner_actor: dict
    route_store: object
    submission_queue: object
    draft_root: Path
    authenticate_current_sources: Callable
    authenticate_completed_job: Callable
    method_review_store: object
    grant_authority: object
    origin_root: Path
    origin_key: bytes = field(repr=False, compare=False)
    run_store: object


def assemble_scanner_review_runtime(engine, components: ScannerReviewComponents):
    """Create only the authenticated, read-only report review service."""
    from .scanner_hackerone_job_seeker import completed_hackerone_job_authenticator
    from .scanner_hackerone_method_review_store import PrivateHackerOneMethodReviewStore
    from .scanner_grant_authority import PrivateScannerGrantAuthority
    from .scanner_hackerone_job_runs import PrivateHackerOneJobRunStore
    from .scanner_platform_route_store import OfflinePlatformRouteStore
    from .scanner_submission_queue import OfflineSubmissionQueue
    from .scanner_report_projection import ScannerReportProjector
    from .scanner_report_review import ScannerReportReviewService

    if type(components) is not ScannerReviewComponents or engine is None:
        raise ScannerRuntimeConfigurationError(
            "Exact trusted scanner review components and engine required")
    actor = components.owner_actor
    method_store = components.method_review_store
    grant_authority = components.grant_authority
    run_store = components.run_store
    keys = (method_store.key, grant_authority.key, run_store._key,
            components.origin_key) if (
                type(method_store) is PrivateHackerOneMethodReviewStore
                and type(grant_authority) is PrivateScannerGrantAuthority
                and type(run_store) is PrivateHackerOneJobRunStore) else ()
    if (type(actor) is not dict or actor.get("role") != "owner"
            or type(actor.get("id")) is not str
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", actor["id"]) is None
            or type(components.route_store) is not OfflinePlatformRouteStore
            or type(components.submission_queue) is not OfflineSubmissionQueue
            or not isinstance(components.draft_root, Path)
            or not components.draft_root.is_absolute()
            or components.draft_root == components.submission_queue.private_root
            or not callable(components.authenticate_current_sources)
            or not callable(components.authenticate_completed_job)
            or type(method_store) is not PrivateHackerOneMethodReviewStore
            or method_store.engine is not engine
            or type(grant_authority) is not PrivateScannerGrantAuthority
            or grant_authority.engine is not engine
            or grant_authority.method_review_store is not method_store
            or type(run_store) is not PrivateHackerOneJobRunStore
            or not isinstance(components.origin_root, Path)
            or not components.origin_root.is_absolute()
            or len(keys) != 4
            or any(type(key) is not bytes or len(key) != 32 for key in keys)
            or len(set(keys)) != len(keys)):
        raise ScannerRuntimeConfigurationError(
            "Exact current report sources and completion authorities required")

    receipt_authenticator = completed_hackerone_job_authenticator(
        engine, actor["id"], method_review_store=method_store,
        grant_authority=grant_authority,
        origin_root=components.origin_root, origin_key=components.origin_key,
        run_store=run_store)

    def authenticate_completed_job(route, current):
        try:
            return (components.authenticate_completed_job(route, current) is True
                    and receipt_authenticator(route, current) is True)
        except Exception:
            return False

    projector = ScannerReportProjector(
        components.submission_queue, components.draft_root)
    return ScannerReportReviewService.from_projector(
        components.route_store, projector=projector,
        authenticate_current_sources=components.authenticate_current_sources,
        authenticate_completed_job=authenticate_completed_job)


def _validate_components(components: object) -> ScannerRuntimeComponents:
    from .scanner_platform_route_store import OfflinePlatformRouteStore
    from .scanner_submission_queue import OfflineSubmissionQueue
    from .scanner_hackerone_submitter import ScannerSubmissionCredential
    from .scanner_hackerone_method_review_store import (
        PrivateHackerOneMethodReviewStore,
    )
    from .scanner_grant_authority import PrivateScannerGrantAuthority
    from .scanner_hackerone_job_runs import PrivateHackerOneJobRunStore
    from .owned_test_dispatch import OwnedTestJobDispatcher

    if type(components) is not ScannerRuntimeComponents:
        raise ScannerRuntimeConfigurationError(
            "Exact trusted scanner runtime components required")
    actor = components.owner_actor
    if (type(actor) is not dict or actor.get("role") != "owner"
            or type(actor.get("id")) is not str
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", actor["id"]) is None):
        raise ScannerRuntimeConfigurationError("Exact owner actor required")
    if (type(components.route_store) is not OfflinePlatformRouteStore
            or type(components.submission_queue) is not OfflineSubmissionQueue
            or not isinstance(components.draft_root, Path)
            or not components.draft_root.is_absolute()
            or components.draft_root == components.submission_queue.private_root
            or not callable(components.authenticate_current_sources)
            or not callable(components.authenticate_completed_job)
            or not isinstance(components.approval_root, Path)
            or not components.approval_root.is_absolute()
            or type(components.approval_key) is not bytes
            or len(components.approval_key) != 32):
        raise ScannerRuntimeConfigurationError(
            "Exact private stores and independent source authenticators required")
    credentials = components.submission_credentials
    if (type(credentials) is not dict or len(credentials) > 16
            or credentials and actor["id"] not in credentials
            or any(type(owner) is not str
                   or type(credential) is not ScannerSubmissionCredential
                   or credential.owner_id != owner
                   for owner, credential in credentials.items())):
        raise ScannerRuntimeConfigurationError(
            "Protected owner-bound platform credential bindings required")
    if (type(components.job_worker_arguments) is not dict
            or "route_store" in components.job_worker_arguments
            or "report_projector" in components.job_worker_arguments
            or type(components.job_worker_arguments.get("workflow_arguments")) is not dict
            or components.job_worker_arguments["workflow_arguments"].get(
                "submission_queue") is not components.submission_queue):
        raise ScannerRuntimeConfigurationError(
            "Job worker must use the shared offline submission queue")
    owned_dispatcher = components.owned_test_job_dispatcher
    if (owned_dispatcher is not None
            and (type(owned_dispatcher) is not OwnedTestJobDispatcher
                 or owned_dispatcher.owner_id != actor["id"]
                 or not owned_dispatcher.configured)):
        raise ScannerRuntimeConfigurationError(
            "Owned-test dispatcher must be complete and bound to the current owner")
    worker_arguments = components.job_worker_arguments
    method_store = worker_arguments.get("method_review_store")
    grant_authority = worker_arguments.get("grant_authority")
    job_run_store = worker_arguments.get("run_store")
    workflow_arguments = worker_arguments["workflow_arguments"]
    trust_keys = [components.approval_key]
    if (type(method_store) is not PrivateHackerOneMethodReviewStore
            or method_store.engine is None
            or type(grant_authority) is not PrivateScannerGrantAuthority
            or grant_authority.method_review_store is not method_store
            or type(job_run_store) is not PrivateHackerOneJobRunStore):
        raise ScannerRuntimeConfigurationError(
            "Current owner grant and job stores are required")
    trust_keys.extend((method_store.key, grant_authority.key,
                       job_run_store._key,
                       worker_arguments.get("origin_key")))
    native_key = workflow_arguments.get("native_evidence_key")
    if native_key is not None:
        trust_keys.append(native_key)
    if (any(type(key) is not bytes or len(key) != 32 for key in trust_keys)
            or len(set(trust_keys)) != len(trust_keys)):
        raise ScannerRuntimeConfigurationError(
            "Independent 32-byte scanner trust keys are required")
    if (type(components.scanner_job_poll_seconds) is not int
            or not 15 <= components.scanner_job_poll_seconds <= 900
            or type(components.scanner_submission_poll_seconds) is not int
            or not 5 <= components.scanner_submission_poll_seconds <= 300):
        raise ScannerRuntimeConfigurationError(
            "Scanner worker poll intervals are out of bounds")
    return components


def assemble_scanner_runtime(engine, components: ScannerRuntimeComponents) -> dict:
    """Build the shared report-review, owner-approval and worker services.

    This performs construction only.  It does not call ``run_once``, start a
    worker loop, contact a target or platform, or grant scan/submission scope.
    The server's own runtime validator then checks that every worker uses this
    exact route, projector, archive and queue graph.
    """
    from .scanner_hackerone_job_seeker import (
        HackerOneScannerWorker, completed_hackerone_job_authenticator,
    )
    from .scanner_hackerone_submitter import ScannerSubmissionWorker
    from .scanner_report_projection import ScannerReportProjector
    from .scanner_report_review import ScannerReportReviewService
    from .scanner_submission_approval_store import (
        OfflineScannerSubmissionApprovalStore,
    )

    config = _validate_components(components)
    if engine is None:
        raise ScannerRuntimeConfigurationError("Current database engine required")
    projector = ScannerReportProjector(
        config.submission_queue, config.draft_root)
    job_arguments = dict(config.job_worker_arguments)
    job_arguments["route_store"] = config.route_store
    job_arguments["report_projector"] = projector
    receipt_authenticator = completed_hackerone_job_authenticator(
        engine, config.owner_actor["id"],
        method_review_store=job_arguments["method_review_store"],
        grant_authority=job_arguments["grant_authority"],
        origin_root=job_arguments["origin_root"],
        origin_key=job_arguments["origin_key"],
        run_store=job_arguments["run_store"])

    def authenticate_completed_job(route, current):
        # Deployment code may add a stricter route-specific check, but cannot
        # replace the rebuilt-current-job and signed-receipt gate.
        try:
            return (config.authenticate_completed_job(route, current) is True
                    and receipt_authenticator(route, current) is True)
        except Exception:
            return False

    review_service = ScannerReportReviewService.from_projector(
        config.route_store,
        projector=projector,
        authenticate_current_sources=config.authenticate_current_sources,
        authenticate_completed_job=authenticate_completed_job)
    approval_store = OfflineScannerSubmissionApprovalStore(
        config.approval_root, engine=engine, trust_key=config.approval_key,
        review_service=review_service)

    return {
        "scanner_report_review_service": review_service,
        "scanner_submission_approval_store": approval_store,
        "scanner_submission_worker_factory": (
            (lambda actual_engine, actual_approval_store: ScannerSubmissionWorker(
                actual_engine, actual_approval_store,
                config.submission_credentials))
            if config.submission_credentials else None),
        "scanner_job_worker_factory":
            lambda actual_engine: HackerOneScannerWorker(
                actual_engine, dict(config.owner_actor),
                arguments=dict(job_arguments)),
        "owned_test_job_dispatcher": config.owned_test_job_dispatcher,
        "scanner_submission_poll_seconds":
            config.scanner_submission_poll_seconds,
        "scanner_job_poll_seconds": config.scanner_job_poll_seconds,
    }


def _load_components_provider(environ: Mapping[str, str]):
    # Runtime composition belongs to this package. Deployments supply protected
    # file references through the built-in provider instead of selecting an
    # arbitrary callback module that can silently omit policy/verifier gates.
    module_name = environ.get("CHOSENBBH_SCANNER_RUNTIME_COMPONENTS_MODULE",
                             _BUILTIN_COMPONENTS_MODULE)
    if module_name != _BUILTIN_COMPONENTS_MODULE:
        raise ScannerRuntimeConfigurationError(
            "Use the built-in scanner runtime components provider")
    from . import scanner_runtime_components as module
    loader = getattr(module, "load_scanner_runtime_components", None)
    if not callable(loader):
        raise ScannerRuntimeConfigurationError(
            "Scanner runtime components entrypoint unavailable")
    return loader


def build_scanner_runtime(engine) -> dict:
    """Load protected deployment dependencies and assemble the exact graph."""
    loader = _load_components_provider(os.environ)
    try:
        components = loader(engine)
    except ScannerRuntimeConfigurationError:
        raise
    except Exception as exc:
        raise ScannerRuntimeConfigurationError(
            "Trusted scanner runtime components unavailable") from exc
    return assemble_scanner_runtime(engine, components)


def build_scanner_review_runtime(engine):
    """Load protected current-source readers and expose owner report review only."""
    from .scanner_runtime_components import load_scanner_review_components
    try:
        components = load_scanner_review_components(engine)
    except ScannerRuntimeConfigurationError:
        raise
    except Exception as exc:
        raise ScannerRuntimeConfigurationError(
            "Trusted scanner review components unavailable") from exc
    return assemble_scanner_review_runtime(engine, components)
