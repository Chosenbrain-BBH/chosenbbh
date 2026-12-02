"""Explicit environment configuration; no embedded secrets or database defaults."""
import asyncio
from importlib import import_module
import logging
import os
import re
from contextlib import asynccontextmanager
from sqlalchemy import select
from .key_management import mfa_keys_from_environment
from .api import create_api
from .database import make_engine, users
from .migrations import require_current


def _validate_scanner_runtime_bundle(runtime):
    required = {
        'scanner_report_review_service',
        'scanner_submission_approval_store',
        'scanner_submission_worker_factory',
        'scanner_job_worker_factory',
    }
    optional = {'scanner_submission_poll_seconds', 'scanner_job_poll_seconds',
                'owned_test_job_dispatcher'}
    if (type(runtime) is not dict or not required.issubset(runtime)
            or set(runtime) - required - optional):
        raise ValueError('Exact complete scanner runtime bundle required')
    if (runtime['scanner_submission_worker_factory'] is not None
            and not callable(runtime['scanner_submission_worker_factory'])
            or not callable(runtime['scanner_job_worker_factory'])
            or runtime['scanner_report_review_service'] is None
            or runtime['scanner_submission_approval_store'] is None):
        raise ValueError('Scanner runtime services and workers are required')
    if (type(runtime.get('scanner_submission_poll_seconds', 30)) is not int
            or not 5 <= runtime.get('scanner_submission_poll_seconds', 30) <= 300
            or type(runtime.get('scanner_job_poll_seconds', 60)) is not int
            or not 15 <= runtime.get('scanner_job_poll_seconds', 60) <= 900):
        raise ValueError('Scanner runtime poll intervals are out of bounds')
    return runtime


def _validate_scanner_runtime_links(*, engine, review_service, approval_store,
                                    submission_worker, job_worker):
    """Reject a runtime whose verified-report path is split across stores.

    The API validates the owner-facing services, while the worker constructors
    validate their individual dependencies. This joins those checks so a
    scanner cannot write to one route, queue, or projector while the review
    endpoint reads another.
    """
    from .scanner_collector_archive import ScannerCollectorArchive
    from .scanner_hackerone_job_seeker import HackerOneScannerWorker
    from .scanner_hackerone_submitter import ScannerSubmissionWorker
    from .scanner_platform_route_store import OfflinePlatformRouteStore
    from .scanner_report_projection import ScannerReportProjector
    from .scanner_report_review import ScannerReportReviewService
    from .scanner_submission_approval_store import OfflineScannerSubmissionApprovalStore
    from .scanner_verification_dispatch import OfflineVerificationDispatcher

    if (type(review_service) is not ScannerReportReviewService
            or type(approval_store) is not OfflineScannerSubmissionApprovalStore
            or approval_store.engine is not engine
            or approval_store.review_service is not review_service
            or submission_worker is not None and (
                type(submission_worker) is not ScannerSubmissionWorker
                or submission_worker.approval_store is not approval_store)
            or type(job_worker) is not HackerOneScannerWorker):
        raise ValueError('Exact linked scanner runtime services required')
    arguments = job_worker.arguments
    workflow = arguments.get('workflow_arguments')
    projector = arguments.get('report_projector')
    dispatcher = arguments.get('verification_dispatcher')
    dispatcher_factory = arguments.get('verification_dispatcher_factory')
    route_store = arguments.get('route_store')
    verifier_configured = (
        type(dispatcher) is OfflineVerificationDispatcher
        and dispatcher_factory is None
    ) or (
        dispatcher is None and callable(dispatcher_factory)
    )
    if (type(route_store) is not OfflinePlatformRouteStore
            or route_store is not review_service.route_store
            or type(projector) is not ScannerReportProjector
            or projector is not review_service.projector
            or not verifier_configured
            or not isinstance(workflow, dict)
            or not callable(workflow.get('prepare_source_verification'))
            or not callable(workflow.get('prepare_verification_bundle'))
            or workflow.get('submission_queue') is not projector.queue
            or type(workflow.get('collector_archive')) is not ScannerCollectorArchive
            or not callable(arguments.get('load_current_program_review'))
            or not callable(arguments.get('authenticate_current_policy'))):
        raise ValueError(
            'Scanner, verifier, report review, and same-platform route must share current stores')
    return True


def _instantiate_scanner_runtime_services(engine, runtime):
    """Construct and validate the exact worker graph without starting it.

    Startup and the deployment preflight use this shared path so a preflight
    cannot report ready for a service graph that the API would reject. Worker
    ``run_once`` methods are intentionally never called here.
    """
    runtime = _validate_scanner_runtime_bundle(runtime)
    from .scanner_hackerone_submitter import ScannerSubmissionWorker
    from .scanner_hackerone_job_seeker import HackerOneScannerWorker

    review_service = runtime['scanner_report_review_service']
    approval_store = runtime['scanner_submission_approval_store']
    submission_factory = runtime['scanner_submission_worker_factory']
    submission_worker = (submission_factory(engine, approval_store)
                         if submission_factory is not None else None)
    if (submission_worker is not None
            and (type(submission_worker) is not ScannerSubmissionWorker
                 or submission_worker.engine is not engine
                 or submission_worker.approval_store is not approval_store)):
        raise ValueError('Scanner submitter must use this server and approval store')

    job_worker = runtime['scanner_job_worker_factory'](engine)
    if (type(job_worker) is not HackerOneScannerWorker
            or job_worker.engine is not engine):
        raise ValueError('Scanner job worker must use this server engine')
    owned_test_dispatcher = runtime.get('owned_test_job_dispatcher')
    if owned_test_dispatcher is not None:
        from .owned_test_dispatch import OwnedTestJobDispatcher
        if (type(owned_test_dispatcher) is not OwnedTestJobDispatcher
                or owned_test_dispatcher.owner_id != job_worker.actor.get('id')
                or not owned_test_dispatcher.configured):
            raise ValueError(
                'Owned-test dispatcher must be complete and bound to the scanner owner')
    arguments = job_worker.arguments
    method_review_store = arguments['method_review_store']
    grant_authority = arguments['grant_authority']
    _validate_scanner_runtime_links(
        engine=engine,
        review_service=review_service,
        approval_store=approval_store,
        submission_worker=submission_worker,
        job_worker=job_worker)
    return {
        'scanner_report_review_service': review_service,
        'scanner_submission_approval_store': approval_store,
        'scanner_submission_worker': submission_worker,
        'scanner_job_worker': job_worker,
        'scanner_method_review_store': method_review_store,
        'scanner_grant_authority': grant_authority,
        'owned_test_job_dispatcher': owned_test_dispatcher,
        'scanner_submission_poll_seconds': runtime.get(
            'scanner_submission_poll_seconds', 30),
        'scanner_job_poll_seconds': runtime.get('scanner_job_poll_seconds', 60),
    }


def _scanner_job_tick(result) -> dict:
    """Summarize a scanner tick without implying full policy coverage."""
    if hasattr(result, 'reason'):
        return {
            'state': 'held',
            'stage': getattr(result, 'stage', None),
            'reason': result.reason,
        }
    outcome = getattr(result, 'outcome', None)
    plan = getattr(result, 'plan', None)
    lanes = [(plan, outcome)]
    source_result = getattr(result, 'source_campaign_result', None)
    if source_result is not None:
        lanes.append((getattr(source_result, 'plan', None),
                      getattr(source_result, 'outcome', None)))
    result_coverage = getattr(result, 'coverage_status', 'unavailable')
    result_uncovered = getattr(result, 'uncovered_security_topics', None)
    from .scanner_hackerone_job_seeker import _aggregate_scanner_plan_coverage
    plans = tuple(item[0] for item in lanes)
    expected_coverage, expected_uncovered = _aggregate_scanner_plan_coverage(plans)
    lane_reports = []
    lane_shapes_valid = True
    for lane_plan, lane_outcome in lanes:
        lane_stages = getattr(lane_plan, 'stages', None)
        lane_tool_reports = getattr(lane_outcome, 'tool_reports', None)
        if (type(lane_stages) is not tuple or not lane_stages
                or type(lane_tool_reports) is not tuple
                or len(lane_tool_reports) != len(lane_stages)
                or any(type(report) is not dict
                       or report.get('status') not in {
                           'complete', 'skipped', 'held', 'failed'}
                       for report in lane_tool_reports)):
            lane_shapes_valid = False
            break
        lane_reports.append(lane_tool_reports)
    if (not lane_shapes_valid
            or expected_coverage == 'unavailable'
            or type(result_uncovered) is not tuple
            or result_coverage != expected_coverage
            or result_uncovered != expected_uncovered):
        coverage_status = 'unavailable'
        uncovered_topics = ()
    else:
        coverage_status = expected_coverage
        uncovered_topics = expected_uncovered
    stages = tuple(stage for lane_plan, _ in lanes
                   for stage in getattr(lane_plan, 'stages', ()))
    reports = tuple(report for lane in lane_reports for report in lane)
    return {
        'state': getattr(outcome, 'status', 'completed'),
        'job_id': getattr(result, 'job_id', None),
        'report_reviews': getattr(result, 'report_review_status',
                                  'not_configured'),
        'coverage_status': coverage_status,
        'uncovered_security_topics': uncovered_topics,
        'planned_tool_count': len(stages),
        'completed_tool_count': sum(
            1 for report in reports
            if type(report) is dict and report.get('status') == 'complete'),
    }


def create_app(*, scanner_report_review_service=None,
               scanner_submission_approval_store=None,
               scanner_submission_worker_factory=None,
               scanner_submission_poll_seconds=30,
               scanner_job_worker_factory=None,
               scanner_job_poll_seconds=60,
               scanner_runtime_factory=None,
               scanner_review_runtime_factory=None,
               owned_test_job_dispatcher_factory=None):
    """Build the API with optional, pre-authenticated scanner report services.

    These services are deliberately supplied by trusted deployment code:
    their readers must independently reload the scanner evidence, current
    program policy, and same-platform route. The API keeps the report-review
    and approval endpoints unavailable when those dependencies are omitted.
    The optional submitter factory starts a bounded poller that consumes only
    one-use owner approvals; it is inactive unless deployment code supplies it.
    The optional HackerOne scanner factory starts a bounded job poller and is
    accepted only when report review and approved submission services are also
    configured. Neither worker is active by default.
    """
    from .scanner_hackerone_submitter import ScannerSubmissionWorker
    from .scanner_hackerone_job_seeker import HackerOneScannerWorker
    if (scanner_review_runtime_factory is not None
            and (not callable(scanner_review_runtime_factory)
                 or scanner_runtime_factory is not None
                 or owned_test_job_dispatcher_factory is not None
                 or scanner_report_review_service is not None
                 or scanner_submission_approval_store is not None
                 or scanner_submission_worker_factory is not None
                 or scanner_job_worker_factory is not None
                 or scanner_submission_poll_seconds != 30
                 or scanner_job_poll_seconds != 60)):
        raise ValueError(
            'Scanner review-only factory cannot be mixed with scanner workers or direct services')
    if (scanner_runtime_factory is not None
            and (not callable(scanner_runtime_factory)
                 or scanner_report_review_service is not None
                 or scanner_submission_approval_store is not None
                 or scanner_submission_worker_factory is not None
                 or scanner_job_worker_factory is not None
                 or scanner_submission_poll_seconds != 30
                 or scanner_job_poll_seconds != 60)):
        raise ValueError('Scanner runtime factory cannot be mixed with direct services')
    if (owned_test_job_dispatcher_factory is not None
            and (not callable(owned_test_job_dispatcher_factory)
                 or scanner_runtime_factory is not None
                 or scanner_report_review_service is not None
                 or scanner_submission_approval_store is not None
                 or scanner_submission_worker_factory is not None
                 or scanner_job_worker_factory is not None)):
        raise ValueError(
            'Local owned-test dispatcher cannot be mixed with scanner runtime services')
    if (scanner_submission_worker_factory is not None
            and (not callable(scanner_submission_worker_factory)
                 or scanner_submission_approval_store is None)):
        raise ValueError(
            'Scanner submission worker needs a factory and approval store')
    if (type(scanner_submission_poll_seconds) is not int
            or not 5 <= scanner_submission_poll_seconds <= 300):
        raise ValueError('Scanner submission poll interval must be 5..300 seconds')
    if (scanner_job_worker_factory is not None
            and (not callable(scanner_job_worker_factory)
                 or scanner_report_review_service is None
                 or scanner_submission_approval_store is None
                 or scanner_submission_worker_factory is None)):
        raise ValueError(
            'Scanner job worker needs report review, approval, and submitter services')
    if (type(scanner_job_poll_seconds) is not int
            or not 15 <= scanner_job_poll_seconds <= 900):
        raise ValueError('Scanner job poll interval must be 15..900 seconds')
    database_url = os.environ.get("CHOSENBBH_DATABASE_URL")
    if not database_url:
        raise RuntimeError("CHOSENBBH_DATABASE_URL must be configured securely")
    development = os.environ.get("CHOSENBBH_ENV") == "development"
    if database_url.startswith("sqlite:") and not development:
        raise RuntimeError("SQLite is permitted only in explicit development mode")
    mfa_key = mfa_keys_from_environment(os.environ)
    mfa_setting = os.environ.get(
        'CHOSENBBH_REQUIRE_MFA', 'false' if development else 'true')
    if mfa_setting not in {'true', 'false'}:
        raise RuntimeError('CHOSENBBH_REQUIRE_MFA must be true or false')
    if not development and mfa_setting != 'true':
        raise RuntimeError('Production requires multi-factor authentication')
    require_mfa = mfa_setting == 'true'
    preview_setting = os.environ.get('CHOSENBBH_PRIVATE_DASHBOARD_PREVIEW', 'false')
    if preview_setting not in {'true', 'false'}:
        raise RuntimeError('CHOSENBBH_PRIVATE_DASHBOARD_PREVIEW must be true or false')
    research_keys = None
    if any(name in os.environ for name in ('CHOSENBBH_RESEARCH_ENCRYPTION_KEY', 'CHOSENBBH_RESEARCH_ENCRYPTION_KEYS')):
        from .validation_credentials import research_keys_from_environment
        research_keys = research_keys_from_environment(os.environ)
    if require_mfa and not mfa_key:
        raise RuntimeError("CHOSENBBH_MFA_ENCRYPTION_KEY must be configured securely")
    from .software_review import source_from_environment
    review_source = source_from_environment(os.environ)
    from .engineering_consent import ConsentCatalog
    consent_directory = os.environ.get('CHOSENBBH_ENGINEERING_CONSENT_DIRECTORY')
    consent_catalog = ConsentCatalog(consent_directory) if consent_directory is not None else None
    from .software_comparison_review import source_from_environment as comparison_from_environment
    comparison_source = comparison_from_environment(os.environ)
    from .software_response_review import source_from_environment as response_from_environment
    response_source = response_from_environment(os.environ)
    engine = make_engine(database_url)
    try:
        require_current(engine)
        if scanner_review_runtime_factory is not None:
            from .scanner_report_review import ScannerReportReviewService
            scanner_report_review_service = scanner_review_runtime_factory(engine)
            if type(scanner_report_review_service) is not ScannerReportReviewService:
                raise ValueError('Exact scanner report review service required')
        runtime_services = None
        if scanner_runtime_factory is not None:
            runtime_services = _instantiate_scanner_runtime_services(
                engine, scanner_runtime_factory(engine))
            scanner_report_review_service = runtime_services[
                'scanner_report_review_service']
            scanner_submission_approval_store = runtime_services[
                'scanner_submission_approval_store']
            scanner_submission_poll_seconds = runtime_services[
                'scanner_submission_poll_seconds']
            scanner_job_poll_seconds = runtime_services['scanner_job_poll_seconds']
            scanner_submission_worker_factory = None
            scanner_job_worker_factory = None
        scanner_submission_worker = (runtime_services[
            'scanner_submission_worker'] if runtime_services is not None else None)
        if (runtime_services is None
                and scanner_submission_worker_factory is not None):
            scanner_submission_worker = scanner_submission_worker_factory(
                engine, scanner_submission_approval_store)
            if (type(scanner_submission_worker) is not ScannerSubmissionWorker
                    or scanner_submission_worker.engine is not engine
                    or scanner_submission_worker.approval_store is not
                       scanner_submission_approval_store):
                raise ValueError(
                    'Scanner submitter must use this server and approval store')
        scanner_job_worker = (runtime_services['scanner_job_worker']
                              if runtime_services is not None else None)
        scanner_method_review_store = (runtime_services[
            'scanner_method_review_store'] if runtime_services is not None else None)
        scanner_grant_authority = (runtime_services[
            'scanner_grant_authority'] if runtime_services is not None else None)
        owned_test_job_dispatcher = (runtime_services[
            'owned_test_job_dispatcher'] if runtime_services is not None else None)
        if owned_test_job_dispatcher_factory is not None:
            from .owned_test_dispatch import OwnedTestJobDispatcher
            owned_test_job_dispatcher = owned_test_job_dispatcher_factory(engine)
            with engine.connect() as conn:
                active_owner = conn.execute(select(users.c.id).where(
                    users.c.id == getattr(owned_test_job_dispatcher, 'owner_id', None),
                    users.c.role == 'owner', users.c.active.is_(True))).first()
            if (type(owned_test_job_dispatcher) is not OwnedTestJobDispatcher
                    or not owned_test_job_dispatcher.configured
                    or active_owner is None):
                raise ValueError(
                    'Owned-test dispatcher must bind to a configured active owner')
        if runtime_services is None and scanner_job_worker_factory is not None:
            scanner_job_worker = scanner_job_worker_factory(engine)
            if (type(scanner_job_worker) is not HackerOneScannerWorker
                    or scanner_job_worker.engine is not engine):
                raise ValueError(
                    'Scanner job worker must use this server engine')
            scanner_method_review_store = scanner_job_worker.arguments[
                'method_review_store']
            scanner_grant_authority = scanner_job_worker.arguments[
                'grant_authority']
        if scanner_job_worker is not None and runtime_services is None:
            _validate_scanner_runtime_links(
                engine=engine,
                review_service=scanner_report_review_service,
                approval_store=scanner_submission_approval_store,
                submission_worker=scanner_submission_worker,
                job_worker=scanner_job_worker)
        observer_key = os.environ.get('CHOSENBBH_RUNTIME_OBSERVER_PUBLIC_KEY')
        if observer_key is not None:
            import re
            if re.fullmatch('[0-9a-f]{64}', observer_key) is None:
                raise ValueError('Pinned runtime observer public key must be 32-byte lowercase hex')
            observer_key = bytes.fromhex(observer_key)
        notifications = None
        push_config = os.environ.get('CHOSENBBH_PUSH_CONFIG_FILE')
        if push_config:
            from .notification_configuration import load
            notifications = load(engine, push_config)
        from .report_checkpoint_configuration import source_from_environment as delivery_from_environment
        delivery_status = 'not_configured'
        try:
            delivery_configuration = delivery_from_environment(engine, os.environ)
            if delivery_configuration is not None:
                delivery_status = 'validated'
        except ValueError:
            # An optional reporting prerequisite must not interrupt unrelated
            # owner controls, finance or navigation. Routes remain unavailable.
            delivery_configuration = None
            delivery_status = 'unavailable'
            logging.warning('report_checkpoint_configuration_unavailable')
        app = create_api(
            engine, require_tls=not development, mfa_key=mfa_key,
            require_mfa=require_mfa, notifications=notifications,
            software_review_source=review_source,
            engineering_consent_catalog=consent_catalog,
            software_comparison_source=comparison_source,
            software_response_source=response_source,
            research_keys=research_keys,
            runtime_observer_public_key=observer_key,
            report_delivery_configuration=delivery_configuration,
            scanner_report_review_service=scanner_report_review_service,
            scanner_submission_approval_store=scanner_submission_approval_store,
            scanner_method_review_store=scanner_method_review_store,
            scanner_grant_authority=scanner_grant_authority,
            owned_test_job_dispatcher=owned_test_job_dispatcher)
        app.state.scanner_report_review_status = (
            'configured' if scanner_report_review_service is not None
            else 'not_configured')
        app.state.scanner_submission_approval_status = (
            'configured' if scanner_submission_approval_store is not None
            else 'not_configured')
        app.state.scanner_submission_worker_status = (
            'configured' if scanner_submission_worker is not None
            else 'not_configured')
        app.state.scanner_job_worker_status = (
            'configured' if scanner_job_worker is not None
            else 'not_configured')
        app.state.owned_test_worker_status = (
            'configured' if owned_test_job_dispatcher is not None
            else 'not_configured')
        app.state.scanner_job_worker_last_tick = None
        app.state.scanner_job_worker_last_tick_observed_at = None
        scanner_status_actor = getattr(scanner_job_worker, 'actor', None)
        app.state.scanner_job_worker_owner_id = (
            scanner_status_actor.get('id')
            if type(scanner_status_actor) is dict
            and scanner_status_actor.get('role') == 'owner'
            and type(scanner_status_actor.get('id')) is str else None)
        app.state.scanner_job_worker_last_result = None
        app.state.report_delivery_configuration_status = delivery_status
        if preview_setting == 'true':
            from .private_dashboard import PrivateDashboardBoundary
            app.state.private_dashboard_preview = True
            app.add_middleware(PrivateDashboardBoundary)
        original_lifespan = app.router.lifespan_context

        @asynccontextmanager
        async def lifespan(instance):
            submission_task = None
            submission_stop = None
            scanner_task = None
            scanner_stop = None
            try:
                async with original_lifespan(instance) as state:
                    if scanner_submission_worker is not None:
                        submission_stop = asyncio.Event()
                        async def run_approved_submissions():
                            while not submission_stop.is_set():
                                try:
                                    # This worker consumes only expiring,
                                    # owner-confirmed one-use approvals.
                                    await asyncio.to_thread(
                                        scanner_submission_worker.run_once)
                                except Exception:
                                    # The worker records terminal delivery
                                    # outcomes; never log request or credential
                                    # material through an exception string.
                                    logging.warning(
                                        'scanner_submission_worker_tick_failed')
                                if not submission_stop.is_set():
                                    try:
                                        await asyncio.wait_for(
                                            submission_stop.wait(),
                                            timeout=scanner_submission_poll_seconds)
                                    except asyncio.TimeoutError:
                                        pass
                        submission_task = asyncio.create_task(
                            run_approved_submissions(),
                            name='chosenbbh-approved-scanner-submitter')
                    if scanner_job_worker is not None:
                        scanner_stop = asyncio.Event()
                        async def run_scanner_jobs():
                            while not scanner_stop.is_set():
                                try:
                                    result = await asyncio.to_thread(
                                        scanner_job_worker.run_once)
                                    from .scanner_runtime_status import record_scanner_tick
                                    record_scanner_tick(instance.state,
                                        _scanner_job_tick(result), result)
                                except Exception:
                                    # Keep target data, report contents, and
                                    # credentials out of service logs.
                                    from .scanner_runtime_status import record_scanner_failure
                                    record_scanner_failure(instance.state)
                                    logging.warning(
                                        'scanner_job_worker_tick_failed')
                                if not scanner_stop.is_set():
                                    try:
                                        await asyncio.wait_for(
                                            scanner_stop.wait(),
                                            timeout=scanner_job_poll_seconds)
                                    except asyncio.TimeoutError:
                                        pass
                        scanner_task = asyncio.create_task(
                            run_scanner_jobs(),
                            name='chosenbbh-authorized-scanner-job-finder')
                    yield state
            finally:
                if submission_stop is not None:
                    submission_stop.set()
                if scanner_stop is not None:
                    scanner_stop.set()
                tasks = [task for task in (scanner_task, submission_task)
                         if task is not None]
                if tasks:
                    # Let any in-flight bounded HTTPS request finish before
                    # disposing the database engine still in use. Scanner
                    # stages have their own finite request/deadline bounds.
                    await asyncio.gather(*tasks)
                engine.dispose()

        app.router.lifespan_context = lifespan
        return app
    except Exception:
        engine.dispose()
        raise


_SCANNER_RUNTIME_MODULE = re.compile(
    r"chosenbbh(?:\.[A-Za-z_][A-Za-z0-9_]*)+\Z")


def scanner_runtime_factory_from_environment(environ=None):
    """Select the package-owned provider when its protected manifest exists.

    Deployments may explicitly name only the built-in runtime entrypoint. The
    provider validates its owner-private manifest and refuses an incomplete
    verifier or source graph before workers can start.
    """
    values = os.environ if environ is None else environ
    module_name = values.get('CHOSENBBH_SCANNER_RUNTIME_MODULE')
    manifest_path = values.get('CHOSENBBH_SCANNER_RUNTIME_COMPONENTS_CONFIG')
    if module_name in (None, '') and not manifest_path:
        return None
    if module_name in (None, ''):
        module_name = 'chosenbbh.scanner_runtime'
    if (type(module_name) is not str
            or module_name != 'chosenbbh.scanner_runtime'
            or not _SCANNER_RUNTIME_MODULE.fullmatch(module_name)):
        raise ValueError('Use the built-in ChosenBBH scanner runtime')
    from .scanner_runtime import build_scanner_runtime
    return build_scanner_runtime


def scanner_review_runtime_factory_from_environment(environ=None):
    """Select the built-in owner report reader without enabling worker loops."""
    values = os.environ if environ is None else environ
    manifest_path = values.get('CHOSENBBH_SCANNER_REVIEW_COMPONENTS_CONFIG')
    if manifest_path is None:
        return None
    if type(manifest_path) is not str or not manifest_path:
        raise ValueError('Scanner review components manifest must be configured')
    if any(name in values for name in (
            'CHOSENBBH_SCANNER_RUNTIME_COMPONENTS_CONFIG',
            'CHOSENBBH_SCANNER_RUNTIME_MODULE',
            'CHOSENBBH_SCANNER_JOB_WORKER_MODULE')):
        raise ValueError('Scanner review-only and full scanner runtimes are mutually exclusive')
    from .scanner_runtime import build_scanner_review_runtime
    return build_scanner_review_runtime


def owned_test_fixture_factory_from_environment(environ=None):
    """Load the opt-in local-only negative-control fixture runtime.

    The fixture can run only with an explicit development-mode SQLite database,
    one active owner ID, and an absolute owner-private report directory. It
    never enables a website/source scanner or a platform submission route.
    """
    values = os.environ if environ is None else environ
    enabled = values.get('CHOSENBBH_LOCAL_OWNED_FIXTURE_MODE', 'false')
    if enabled not in {'true', 'false'}:
        raise ValueError('Local owned fixture mode must be true or false')
    if enabled != 'true':
        return None
    database_url = values.get('CHOSENBBH_DATABASE_URL', '')
    if (values.get('CHOSENBBH_ENV') != 'development'
            or not database_url.startswith('sqlite:')
            or values.get('CHOSENBBH_SCANNER_RUNTIME_MODULE')
            or values.get('CHOSENBBH_SCANNER_RUNTIME_COMPONENTS_CONFIG')
            or values.get('CHOSENBBH_SCANNER_JOB_WORKER_MODULE')):
        raise ValueError(
            'Local owned fixture requires development SQLite and no scanner runtime')
    owner_id = values.get('CHOSENBBH_LOCAL_FIXTURE_OWNER_ID')
    private_root_text = values.get('CHOSENBBH_LOCAL_FIXTURE_PRIVATE_ROOT')
    if (type(owner_id) is not str
            or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', owner_id) is None
            or type(private_root_text) is not str or not private_root_text):
        raise ValueError('Local fixture owner and private report root are required')
    from pathlib import Path
    private_root = Path(private_root_text)
    if not private_root.is_absolute() or private_root.is_symlink():
        raise ValueError('Local fixture report root must be absolute and non-symlinked')

    def build(engine):
        from .local_owned_fixture import build_local_owned_fixture_dispatcher
        return build_local_owned_fixture_dispatcher(owner_id, private_root)
    return build


def create_configured_app():
    """Uvicorn factory entrypoint for separate review, scanner or fixture modes."""
    return create_app(
        scanner_runtime_factory=scanner_runtime_factory_from_environment(),
        scanner_review_runtime_factory=
            scanner_review_runtime_factory_from_environment(),
        owned_test_job_dispatcher_factory=
            owned_test_fixture_factory_from_environment())
