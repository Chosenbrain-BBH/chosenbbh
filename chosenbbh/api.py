"""Private control API. No public signup, scanner execution or submission endpoint."""
import json
from datetime import datetime
from typing import Optional
# Import an exception type only; this API does not launch a process.
from subprocess import TimeoutExpired  # nosec B404
from fastapi import FastAPI, Depends, HTTPException, Request, Query
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, Field, ConfigDict, StrictBool
from sqlalchemy import text

from .accounts import Accounts, AccessDenied
from .control import ControlStore
from .jobs import ResearchQueue
from .validation_jobs import ValidationQueue
from .scheduler import ResearchScheduler
from .review import FindingReview
from .controlled_reporting import ControlledReporting
from .spending import Spending
from .model_egress import ModelEgress
from .model_billing import ModelPrices
from .evaluation import evaluate_investigation, EvaluationHistory
from .memory import ResearchMemory
from .retrospectives import Retrospectives
from .dashboard import Dashboard
from .improvements import SoftwareImprovements
from .software_checks import SoftwareChecks
from .discovery_access import DiscoveryAccess
from .opportunities import Opportunities
from .discovery_queue import DiscoveryQueue
from .opportunity_review import OpportunityReview
from .report_links import ReportLinks


class StrictInput(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PlatformSetupStatusInput(StrictInput):
    status: str = Field(pattern='^(open|deferred)$')


class NamedProgramApprovalInput(StrictInput):
    proposal_sha256: str = Field(pattern='^[0-9a-f]{64}$')
    expires_at: int = Field(strict=True, gt=0)
    request_key: str = Field(min_length=1, max_length=200)
    policy_text_retention_approved: StrictBool
    audit_metadata_retention_approved: StrictBool
    schedule_approved: StrictBool


class ProgramReviewInput(StrictInput):
    scope_rules: Optional[dict] = None
    snapshot_id: str = Field(min_length=36, max_length=36)
    decision: str = Field(pattern='^(consider_for_planning|defer|exclude)$')
    scope_ids: list[str] = Field(max_length=20)
    rationale: str = Field(min_length=1, max_length=4000)
    policy_reference: str = Field(min_length=1, max_length=4000)
    core_platform_policy_reference: str = Field(min_length=1, max_length=4000)
    policy_and_restrictions_reviewed: bool = Field(strict=True)
    request_key: str = Field(min_length=1, max_length=200)


class IntigritiPolicyReviewInput(StrictInput):
    decision: str = Field(pattern='^(consider_for_planning|defer|exclude)$')
    domain_ids: list[str] = Field(max_length=20)
    rationale: str = Field(min_length=1, max_length=4000)
    policy_reference: str = Field(min_length=1, max_length=4000)
    core_platform_policy_reference: str = Field(min_length=1, max_length=4000)
    policy_and_restrictions_reviewed: bool = Field(strict=True)
    request_key: str = Field(min_length=1, max_length=100)


class BugcrowdPolicyTargetInput(StrictInput):
    engagement_id: str = Field(min_length=36, max_length=36)
    group_id: str = Field(min_length=36, max_length=36)
    target_id: str = Field(min_length=36, max_length=36)


class YesWeHackPolicyReviewInput(StrictInput):
    decision: str = Field(pattern='^(consider_for_planning|defer|exclude)$')
    scope_observation_ids: list[str] = Field(max_length=20)
    rationale: str = Field(min_length=1, max_length=4000)
    policy_reference: str = Field(min_length=1, max_length=4000)
    core_platform_policy_reference: str = Field(min_length=1, max_length=4000)
    policy_and_restrictions_reviewed: bool = Field(strict=True)
    request_key: str = Field(min_length=1, max_length=100)


class BugcrowdPolicyReviewInput(StrictInput):
    decision: str = Field(pattern='^(consider_for_planning|defer|exclude)$')
    selected_targets: list[BugcrowdPolicyTargetInput] = Field(max_length=20)
    rationale: str = Field(min_length=1, max_length=4000)
    policy_reference: str = Field(min_length=1, max_length=4000)
    core_platform_policy_reference: str = Field(min_length=1, max_length=4000)
    policy_and_restrictions_reviewed: bool = Field(strict=True)
    request_key: str = Field(min_length=1, max_length=100)


class SoftwareReviewInput(StrictInput):
    decision: str = Field(pattern='^(defer|reject)$')
    rationale: str = Field(min_length=1, max_length=4000)
    request_key: str = Field(min_length=1, max_length=200)


class FinancialSourceReviewInput(StrictInput):
    run_id: str = Field(min_length=36,max_length=36)
    object_sha256: str = Field(pattern='^[0-9a-f]{64}$')
    decision: str = Field(pattern='^(award_confirmed_by_user|payment_received_by_user|excluded|needs_context)$')
    currency: Optional[str] = Field(default=None,pattern='^[A-Z]{3}$')
    account_ownership_reviewed: bool = Field(strict=True)
    recipient_amount_reviewed: bool = Field(strict=True)
    receipt_reviewed: bool = Field(strict=True)
    evidence_sha256: Optional[str] = Field(default=None,pattern='^[0-9a-f]{64}$')
    rationale: str = Field(min_length=1,max_length=2000,repr=False)
    retention_seconds: int = Field(ge=3600,le=2592000,strict=True)
    audit_metadata_retention_approved: bool = Field(strict=True)
    request_key: str = Field(min_length=1,max_length=200)
    expected_current_review: Optional[str] = Field(default=None,min_length=36,max_length=36)


class ComparisonConsentInput(StrictInput):
    review_sha256: str = Field(pattern='^[0-9a-f]{64}$')
    request_key: str = Field(min_length=1,max_length=200)
    expires_at: int = Field(strict=True)
    execution_consent: bool = Field(strict=True)


class ActivityQuestionInput(StrictInput):
    question: str = Field(min_length=1,max_length=2000,pattern=r'\S',repr=False)


class PushDeviceInput(StrictInput):
    installation_id: str = Field(min_length=36, max_length=36)
    device_token: str = Field(min_length=64, max_length=512, pattern='^[0-9a-f]+$', repr=False)
    generic_alerts_approved: bool = Field(strict=True)
    expected_active_device: Optional[str] = Field(default=None,
        pattern='^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')


class LogoutInput(StrictInput):
    installation_id: Optional[str] = Field(default=None,
        pattern='^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')


class LoginInput(StrictInput):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256, repr=False)
    otp: Optional[str] = Field(default=None, pattern="^[0-9]{6}$", repr=False)
    recovery_code: Optional[str] = Field(default=None, min_length=20, max_length=128, repr=False)


class RegistrationInput(StrictInput):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=12, max_length=256, repr=False)
    invitation: str = Field(min_length=32, max_length=128, repr=False)


class MFAEnrollmentInput(StrictInput):
    password: str = Field(min_length=1, max_length=256, repr=False)


class MFAReplacementInput(MFAEnrollmentInput):
    otp: Optional[str] = Field(default=None, pattern="^[0-9]{6}$", repr=False)
    recovery_code: Optional[str] = Field(default=None, min_length=20, max_length=128, repr=False)


class MFAConfirmationInput(StrictInput):
    otp: str = Field(pattern="^[0-9]{6}$", repr=False)


class InvitationInput(StrictInput):
    email: str = Field(min_length=3, max_length=254)
    role: str = Field(pattern="^(researcher|reviewer)$")


class GrantInput(StrictInput):
    user_id: str = Field(min_length=36, max_length=36)


class JobInput(StrictInput):
    authorization_id: str = Field(min_length=36, max_length=36)
    dedupe_key: str = Field(min_length=1, max_length=200)


class ModelJobInput(JobInput):
    price_policy_id: str = Field(min_length=36, max_length=36)


class ReviewInput(StrictInput):
    observation_id: str = Field(min_length=36, max_length=36)
    decision: str = Field(pattern="^(false_positive|insufficient_evidence|needs_validation|known_duplicate)$")
    rationale: str = Field(min_length=1, max_length=10000)
    request_key: str = Field(min_length=1, max_length=200)
    duplicate_finding_id: Optional[str] = Field(default=None, min_length=36, max_length=36)


class ControlledReportInput(StrictInput):
    observation_id: str = Field(min_length=36, max_length=36)
    request_key: str = Field(min_length=1, max_length=200)
    severity: str = Field(pattern="^(informational|low|medium|high|critical)$")
    severity_rationale: str = Field(min_length=1, max_length=10000)
    impact_assessment: str = Field(min_length=1, max_length=10000)
    expected_revision: Optional[int] = Field(default=None, ge=1)
    revision_reason: Optional[str] = Field(default=None, min_length=1, max_length=2000)
    privacy_expectation_confirmed: bool
    program_reporting_permitted: bool
    duplicate_review_completed: bool


class ReportLinkInput(StrictInput):
    draft_revision: int = Field(strict=True, ge=1)
    observation_request_id: str = Field(min_length=36, max_length=36)
    rationale: str = Field(min_length=1, max_length=2000)
    correspondence_reviewed: bool = Field(strict=True)
    retention_seconds: int = Field(strict=True, ge=3600, le=30*86400)
    audit_metadata_retention_approved: bool = Field(strict=True)
    request_key: str = Field(min_length=1, max_length=200)
    expected_current_link: Optional[str] = Field(default=None, min_length=36, max_length=36)


class BudgetInput(StrictInput):
    owner_id: str = Field(pattern='^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
    program_id: str = Field(min_length=1, max_length=200)
    provider: str = Field(min_length=1, max_length=100)
    model: str = Field(min_length=1, max_length=200)
    policy_reference: str = Field(min_length=1, max_length=2000)
    limit_microunits: int = Field(strict=True, ge=1, le=10**12)
    expires_at: str = Field(min_length=20, max_length=40)
    request_key: str = Field(min_length=1, max_length=200)


class PauseInput(StrictInput):
    paused: bool = Field(strict=True)


class StopInput(StrictInput):
    stopped: bool = Field(strict=True)


class EvaluationCaseInput(StrictInput):
    request_sha256: str = Field(pattern='^[0-9a-f]{64}$')
    disposition: str = Field(pattern='^(suspected|insufficient_evidence|possible_false_positive|possible_duplicate)$')


class EvaluationInput(StrictInput):
    version: int = Field(strict=True, ge=1, le=1)
    review_reference: str = Field(min_length=1, max_length=500)
    cases: list[EvaluationCaseInput] = Field(min_length=1, max_length=200)


class SavedEvaluationInput(StrictInput):
    benchmark: EvaluationInput
    request_key: str = Field(min_length=1, max_length=200)


class EvaluationComparisonInput(StrictInput):
    baseline_id: str = Field(min_length=36, max_length=36)
    candidate_id: str = Field(min_length=36, max_length=36)


class EngineeringConsentInput(StrictInput):
    review_sha256: str = Field(pattern=r'^[0-9a-f]{64}$')
    request_key: str = Field(min_length=1, max_length=200)
    source_transfer_and_draft_retention_approved: StrictBool


def create_api(engine, *, require_tls=True, mfa_key=None, require_mfa=False, notifications=None, software_review_source=None, engineering_consent_catalog=None, software_comparison_source=None, software_response_source=None, research_keys=None, runtime_observer_public_key=None, report_delivery_configuration=None, scanner_report_review_service=None, scanner_submission_approval_store=None, scanner_method_review_store=None, scanner_grant_authority=None, owned_test_job_dispatcher=None, max_request_body_bytes=1_048_576):
    from .runtime_observation_history import RuntimeObservationHistory
    runtime_history = (RuntimeObservationHistory(engine, runtime_observer_public_key)
        if runtime_observer_public_key is not None else None)
    from .software_review import ReviewSource
    if software_review_source is not None and not isinstance(software_review_source, ReviewSource):
        raise ValueError('Trusted software review source required')
    from .engineering_consent import ConsentCatalog
    if engineering_consent_catalog is not None and not isinstance(engineering_consent_catalog, ConsentCatalog):
        raise ValueError('Trusted engineering consent catalog required')
    from .software_response_review import ResponseSource
    if software_response_source is not None and type(software_response_source) is not ResponseSource:
        raise ValueError('Trusted response review source required')
    from .software_comparison_review import ComparisonSource
    if software_comparison_source is not None and not isinstance(software_comparison_source, ComparisonSource):
        raise ValueError('Trusted comparison source required')
    from .scanner_report_review import ScannerReportReviewService
    if (scanner_report_review_service is not None
            and type(scanner_report_review_service) is not ScannerReportReviewService):
        raise ValueError('Trusted scanner report review service required')
    from .scanner_submission_approval_store import OfflineScannerSubmissionApprovalStore
    if (scanner_submission_approval_store is not None
            and (type(scanner_submission_approval_store) is not OfflineScannerSubmissionApprovalStore
                 or scanner_submission_approval_store.engine is not engine
                 or scanner_submission_approval_store.review_service
                    is not scanner_report_review_service)):
        raise ValueError('Scanner approval store must use the current report review service')
    from .scanner_grant_authority import PrivateScannerGrantAuthority
    from .scanner_hackerone_method_review_store import PrivateHackerOneMethodReviewStore
    if ((scanner_method_review_store is None) != (scanner_grant_authority is None)
            or scanner_method_review_store is not None
               and (type(scanner_method_review_store) is not PrivateHackerOneMethodReviewStore
                    or scanner_method_review_store.engine is not engine
                    or type(scanner_grant_authority) is not PrivateScannerGrantAuthority
                    or scanner_grant_authority.engine is not engine
                    or scanner_grant_authority.method_review_store
                       is not scanner_method_review_store)):
        raise ValueError('Scanner authorization stores must share this server and current method review')
    from .owned_test_dispatch import OwnedTestJobDispatcher
    if (owned_test_job_dispatcher is not None
            and type(owned_test_job_dispatcher) is not OwnedTestJobDispatcher):
        raise ValueError('Trusted owned-test job dispatcher required')
    scanner_outcome_reader = None
    if scanner_submission_approval_store is not None:
        from .scanner_hackerone_outcomes import ScannerHackerOneOutcomeReader
        scanner_outcome_reader = ScannerHackerOneOutcomeReader(
            engine, scanner_submission_approval_store)
    app = FastAPI(title="chosenbbh", docs_url=None, redoc_url=None, openapi_url=None)
    from .http_limits import RequestBodyLimitMiddleware
    app.add_middleware(RequestBodyLimitMiddleware,
                       max_body_bytes=max_request_body_bytes)
    app.state.owned_test_job_dispatcher = owned_test_job_dispatcher
    app.state.owned_test_worker_status = 'not_configured'
    app.state.owned_test_report_store_status = 'not_configured'
    accounts = Accounts(engine, mfa_key=mfa_key, require_mfa=require_mfa)
    control = ControlStore(engine)
    queue = ResearchQueue(engine)
    validation_queue = ValidationQueue(engine)
    scheduler = ResearchScheduler(engine)
    reviews = FindingReview(engine)
    evaluations = EvaluationHistory(engine)
    memory = ResearchMemory(engine)
    retrospectives = Retrospectives(engine)
    dashboard = Dashboard(engine)
    improvements = SoftwareImprovements(engine)
    software_checks = SoftwareChecks(engine)
    bearer = HTTPBearer(auto_error=False)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        if require_tls and request.url.scheme != "https":
            return JSONResponse({"detail": "HTTPS required"}, status_code=400)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.exception_handler(AccessDenied)
    async def denied(request, exc):
        return JSONResponse({"detail": str(exc)}, status_code=403)

    @app.exception_handler(RequestValidationError)
    async def invalid_input(request, exc):
        # Framework defaults may echo submitted passwords/tokens in validation errors.
        return JSONResponse({"detail": [{"loc": error["loc"], "type": error["type"]}
                                       for error in exc.errors()]}, status_code=422)

    def token(credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer)):
        if credentials is None:
            raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Bearer"})
        return credentials.credentials

    def actor(value=Depends(token)):
        try:
            return accounts.authenticate(value)
        except AccessDenied:
            raise HTTPException(401, "Session invalid or expired", headers={"WWW-Authenticate": "Bearer"})

    def owner(user=Depends(actor)):
        if user.get('role') != 'owner':
            raise AccessDenied('Team owner required')
        return user

    from .validation_authorization_api import install_routes as install_validation_authorization_routes
    install_validation_authorization_routes(app,engine,actor,token)
    from .validation_credential_api import install_routes as install_validation_credential_routes
    install_validation_credential_routes(app, engine, actor, token, research_keys)
    from .report_checkpoint_api import install_routes as install_report_checkpoint_routes
    install_report_checkpoint_routes(app, engine, actor, report_delivery_configuration)
    from .scanner_report_review_api import install_routes as install_scanner_report_review_routes
    install_scanner_report_review_routes(app, actor, scanner_report_review_service,
        scanner_submission_approval_store, scanner_outcome_reader, token)
    from .scanner_authorization_api import install_routes as install_scanner_authorization_routes
    install_scanner_authorization_routes(app, engine, actor, token,
        scanner_method_review_store, scanner_grant_authority)
    from .web_dashboard import install_routes as install_web_dashboard_routes
    install_web_dashboard_routes(app)

    @app.post("/auth/login")
    def login(data: LoginInput, request: Request):
        try:
            source = request.client.host if request.client is not None else 'unknown'
            value = accounts.login(data.email, data.password, data.otp,
                                   data.recovery_code, source=source)
        except (AccessDenied, ValueError):
            raise HTTPException(401, "Login unavailable or credentials invalid")
        user = accounts.authenticate(value, allow_enrollment=True)
        with engine.connect() as conn:
            enrollment_required = require_mfa and not accounts.mfa.enabled(conn, user["id"])
        return {"access_token": value, "token_type": "bearer", "expires_in": 600 if enrollment_required else 3600,
                "scope": "mfa_enrollment" if enrollment_required else "control"}

    @app.post("/auth/register", status_code=201)
    def register(data: RegistrationInput):
        try:
            identifier = accounts.register(data.invitation, data.email, data.password)
        except ValueError:
            raise HTTPException(400, "Registration unavailable or input invalid")
        return {"user_id": identifier}

    def enrollment_actor(value=Depends(token)):
        try:
            return accounts.authenticate(value, allow_enrollment=True)
        except AccessDenied:
            raise HTTPException(401, "Session invalid or expired")

    @app.get("/auth/mfa/status")
    def mfa_status(user=Depends(enrollment_actor)):
        with engine.connect() as conn:
            enabled = accounts.mfa.enabled(conn, user["id"])
            remaining = accounts.mfa.recovery_remaining(conn, user["id"])
        return {"enabled":enabled, "required":require_mfa, "enrollment_available":accounts.mfa.cipher is not None,
                "recovery_codes_remaining":remaining}

    @app.post("/auth/mfa/enroll")
    def enroll_mfa(data: MFAEnrollmentInput, user=Depends(enrollment_actor)):
        return accounts.mfa.start(user, data.password)

    @app.post("/auth/mfa/confirm")
    def confirm_mfa(data: MFAConfirmationInput, user=Depends(enrollment_actor)):
        return accounts.mfa.confirm(user, data.otp)

    @app.post("/auth/mfa/replace")
    def replace_mfa(data: MFAReplacementInput, user=Depends(actor), value=Depends(token)):
        return accounts.mfa.start_replacement(user, data.password, value, data.otp, data.recovery_code)

    @app.post("/auth/mfa/replace/confirm")
    def confirm_replacement(data: MFAConfirmationInput, user=Depends(actor), value=Depends(token)):
        return accounts.mfa.confirm_replacement(user, value, data.otp)

    @app.post("/auth/logout", status_code=204)
    def logout(body: Optional[LogoutInput] = None, user=Depends(enrollment_actor), value=Depends(token)):
        accounts.logout(value, user, installation_id=body.installation_id if body else None)

    @app.get("/me")
    def me(user=Depends(actor)):
        if getattr(app.state, 'private_dashboard_preview', False):
            return dict(user, service_mode='private_dashboard_preview')
        return user

    @app.post("/invitations", status_code=201)
    def invite(data: InvitationInput, user=Depends(actor)):
        try:
            value = accounts.invite(user, data.email, data.role)
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(400, "Invalid email")
        return {"invitation": value, "expires_in": 86400}

    @app.get("/invitations")
    def invitation_history(user=Depends(actor)):
        return accounts.list_invitations(user)

    @app.post("/invitations/{invitation_id}/revoke", status_code=204)
    def revoke_invitation(invitation_id: str, user=Depends(actor)):
        try:
            accounts.revoke_invitation(user, invitation_id)
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(409, "Team membership could not be revoked")

    @app.get("/records")
    def list_records(kind: Optional[str] = None, before_record: Optional[str] = None, user=Depends(actor)):
        try:
            return control.list_records(user, kind,
                summary_only=bool(getattr(app.state,'private_dashboard_preview',False)),before_record=before_record)
        except ValueError as exc:
            raise HTTPException(422,str(exc))

    @app.get('/finding-assessments')
    def finding_assessments(user=Depends(actor)):
        from .finding_assessments import summary
        return summary(engine, user)

    @app.get('/evolution-summary')
    def evolution_summary(user=Depends(actor)):
        from .evolution_summary import summary
        return summary(engine, user, runtime_history)

    @app.get('/platform-summary')
    def platform_summary(user=Depends(actor)):
        from .platform_summary import summary
        return summary(engine, user)

    @app.get('/platform-connections')
    def platform_connections(user=Depends(actor)):
        from .platform_connections import summary
        return summary(engine, user)

    @app.post('/platform-connections/{platform}/setup', status_code=201)
    def start_platform_connection_setup(platform: str, user=Depends(actor)):
        from .platform_setup import request_setup
        try:
            return {"action_id": request_setup(engine, user["id"], platform),
                    "activation_performed": False}
        except AccessDenied:
            raise
        except ValueError as error:
            raise HTTPException(422, str(error)) from error

    @app.get("/actions")
    def required_actions(user=Depends(actor)):
        return control.list_records(user, "action")

    @app.post('/actions/{action_id}/setup-status')
    def platform_setup_status(action_id: str, body: PlatformSetupStatusInput, user=Depends(actor)):
        from .platform_setup import set_setup_status
        return set_setup_status(engine, user, action_id, body.status)

    def push_service():
        if notifications is None:
            raise HTTPException(503, 'Private push notifications are not configured')
        return notifications

    @app.get('/notifications')
    def notification_history(user=Depends(actor)):
        return push_service().history(user)

    @app.post('/notifications/devices')
    def register_notification_device(body: PushDeviceInput, user=Depends(actor)):
        try:
            return push_service().register(user, **body.model_dump())
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422, 'Invalid private notification registration') from None

    @app.post('/notifications/devices/{device_id}/disable')
    def disable_notification_device(device_id: str, user=Depends(actor)):
        try:
            return push_service().disable(user, device_id)
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422, 'Invalid private notification device') from None

    @app.get('/dashboard')
    def owner_dashboard(user=Depends(actor)):
        return dashboard.snapshot(user)

    @app.get('/tool-capabilities')
    def tool_capabilities(user=Depends(actor)):
        from .tool_adapters.registry import snapshot
        return snapshot()

    @app.post('/assistant/questions')
    def activity_question(body: ActivityQuestionInput,user=Depends(actor)):
        from .activity_answers import answer
        return answer(engine,user,body.question)

    @app.get('/research-memory/findings')
    def search_memory(program_id: str, rule_id: Optional[str] = None, component: Optional[str] = None,
                      limit: int = 50, user=Depends(actor)):
        try:
            return memory.search(user, program_id, rule_id=rule_id, component=component, limit=limit)
        except ValueError:
            raise HTTPException(422, 'Invalid research memory filters')

    @app.get('/research-memory/advisories')
    def advisory_history(program_id: Optional[str] = None, limit: int = 50, user=Depends(actor)):
        from .advisory_snapshots import AdvisorySnapshots
        try:
            return AdvisorySnapshots(engine).history(user, program_id=program_id, limit=limit)
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422, 'Invalid advisory history filters') from None

    @app.get('/research-memory/advisories/{identifier}')
    def advisory_detail(identifier: str, user=Depends(actor)):
        from .advisory_snapshots import AdvisorySnapshots
        return AdvisorySnapshots(engine).get(user, identifier)

    @app.get('/advisory-refresh-schedules')
    def advisory_refresh_history(limit: int = Query(default=50, ge=1, le=100), user=Depends(actor)):
        from .advisory_refresh import AdvisoryRefresh
        return AdvisoryRefresh(engine).history(user, limit=limit)

    @app.post('/advisory-refresh-schedules/{identifier}/disable')
    def disable_advisory_refresh(identifier: str, user=Depends(actor)):
        from .advisory_refresh import AdvisoryRefresh
        AdvisoryRefresh(engine).disable(user['id'], identifier)
        return {'id': identifier, 'enabled': False, 'collection_started': False}

    @app.get('/research-memory/retrospectives')
    def retrospective_history(program_id: str, limit: int = 50, user=Depends(actor)):
        try:
            return retrospectives.history(user, program_id, limit)
        except ValueError:
            raise HTTPException(422, 'Invalid retrospective filters')

    @app.get('/research-memory/strategy-review')
    def strategy_review(program_id: str, limit: int = 200, user=Depends(actor)):
        try:
            result=retrospectives.strategy_review(user, program_id, limit)
            from .report_links import ReportLinks
            result['platform_feedback']=ReportLinks(engine).program_feedback(user,program_id)
            result['recommendations'].extend(result['platform_feedback']['recommendations'])
            return result
        except ValueError:
            raise HTTPException(422, 'Invalid strategy review filters')

    def consent_catalog(current):
        with engine.connect() as conn:
            improvements._active(conn, current)
        if engineering_consent_catalog is None:
            raise HTTPException(503, 'Private engineering consent is not configured')
        return engineering_consent_catalog

    @app.get('/engineering-consents')
    def engineering_consents(current=Depends(actor)):
        catalog = consent_catalog(current)
        return {'version':'engineering-consent-catalog-v1',
            'requests':[{'id':entry[0]} for entry in catalog.owned(engine, current)],
            'dispatch_started':False, 'candidate_execution_authorized':False,
            'production_change_authorized':False}

    @app.get('/engineering-consents/{consent_id}')
    def engineering_consent_preview(consent_id: str, current=Depends(actor)):
        path = consent_catalog(current).path(engine, current, consent_id)
        from .engineering_operator import review_engineering
        try:
            return dict(review_engineering(engine, path, expected_owner_id=current['id']), id=consent_id)
        except AccessDenied:
            raise
        except (ValueError, OSError, KeyError, TypeError, TimeoutExpired):
            raise HTTPException(409, 'Engineering consent review unavailable') from None

    @app.post('/engineering-consents/{consent_id}/approve')
    def engineering_consent_approve(consent_id: str, data: EngineeringConsentInput, current=Depends(actor)):
        path = consent_catalog(current).path(engine, current, consent_id)
        if data.source_transfer_and_draft_retention_approved is not True:
            raise HTTPException(422, 'Explicit source transfer and draft retention consent required')
        from .engineering_operator import approve_engineering
        try:
            return approve_engineering(engine, path, data.request_key,
                review_sha256=data.review_sha256, expected_owner_id=current['id'], owner_consent=True)
        except AccessDenied:
            raise
        except (ValueError, OSError, KeyError, TypeError, TimeoutExpired):
            raise HTTPException(409, 'Unchanged reviewed engineering consent required') from None

    @app.get('/engineering-generation')
    def engineering_generation_summary(limit: int = Query(default=50, ge=1, le=100), current=Depends(actor)):
        from .engineering_generation import EngineeringGeneration
        return EngineeringGeneration(engine).summary(current, limit)

    @app.post('/engineering-generation/{approval_id}/revoke')
    def revoke_engineering_generation(approval_id: str, current=Depends(actor)):
        from .engineering_generation import EngineeringGeneration
        EngineeringGeneration(engine).revoke(current, approval_id)
        return {'id':approval_id, 'active':False, 'dispatch_started':False}

    @app.get('/software-improvements')
    def software_improvements(limit: int = 50, current=Depends(actor)):
        if not 1 <= limit <= 100:
            raise HTTPException(422, 'Bounded proposal history required')
        return improvements.history(current, limit)

    @app.get('/software-improvements/{proposal_id}')
    def software_proposal(proposal_id: str, current=Depends(actor)):
        return improvements.get(current, proposal_id)

    @app.get('/software-improvements/{proposal_id}/code-review')
    def software_code_review(proposal_id: str, current=Depends(actor)):
        # Check owned access before touching operator-configured filesystem roots.
        improvements.get(current, proposal_id)
        if software_review_source is None:
            raise HTTPException(503, 'Private code review source is not configured')
        from .software_review import build
        try:
            return build(engine, current, proposal_id, software_review_source.repository,
                software_review_source.workspace_root)
        except AccessDenied:
            raise
        except (ValueError, OSError, KeyError, TypeError, TimeoutExpired):
            # Never return filesystem paths, source snippets or Git diagnostics.
            raise HTTPException(409, 'Verified staged code review is unavailable') from None

    def comparison_review(proposal_id, current):
        improvements.get(current, proposal_id)
        if software_comparison_source is None:
            raise HTTPException(503, 'Private comparison source is not configured')
        try:
            return software_comparison_source.review(engine, current, proposal_id)
        except AccessDenied:
            raise
        except (ValueError, OSError, KeyError, TypeError, TimeoutExpired):
            raise HTTPException(409, 'Verified comparison review is unavailable') from None

    @app.get('/software-improvements/{proposal_id}/comparison-consent')
    def software_comparison_review(proposal_id: str, current=Depends(actor)):
        return comparison_review(proposal_id, current)[0]

    @app.post('/software-improvements/{proposal_id}/comparison-consent')
    def software_comparison_approve(proposal_id: str, data: ComparisonConsentInput, current=Depends(actor)):
        preview, binding = comparison_review(proposal_id, current)
        if data.execution_consent is not True:
            raise HTTPException(422, 'Explicit paired execution consent required')
        if data.review_sha256 != preview['review_sha256']:
            raise HTTPException(409, 'Unchanged reviewed comparison required')
        from .software_comparison import SoftwareComparison
        try:
            grant = SoftwareComparison(engine).approve(current, proposal_id, data.request_key,
                binding, expires_at=data.expires_at, execution_consent=True)
            return {'approval_id':grant['id'], 'expires_at':grant['expires_at'],
                'review_sha256':data.review_sha256, 'permission_created':True,
                'dispatch_started':False, 'production_change_authorized':False}
        except ValueError:
            raise HTTPException(422, 'Bounded paired execution consent required') from None

    def response_review(proposal_id, current):
        improvements.get(current, proposal_id)
        if software_response_source is None:
            raise HTTPException(503, 'Private response source is not configured')
        try:
            return software_response_source.review(engine, current, proposal_id)
        except AccessDenied:
            raise
        except (ValueError, OSError, KeyError, TypeError, TimeoutExpired):
            raise HTTPException(409, 'Verified response review is unavailable') from None

    @app.get('/software-improvements/{proposal_id}/response-consent')
    def software_response_review(proposal_id: str, current=Depends(actor)):
        return response_review(proposal_id, current)[0]

    @app.post('/software-improvements/{proposal_id}/response-consent')
    def software_response_approve(proposal_id: str, data: ComparisonConsentInput, current=Depends(actor)):
        preview, binding = response_review(proposal_id, current)
        if data.execution_consent is not True:
            raise HTTPException(422, 'Explicit response execution consent required')
        if data.review_sha256 != preview['review_sha256']:
            raise HTTPException(409, 'Unchanged reviewed response required')
        from .software_response_consent import ResponseConsent
        try:
            grant = ResponseConsent(engine).approve(current, proposal_id, data.request_key,
                binding, expires_at=data.expires_at, execution_consent=True)
            return {'approval_id':grant['id'], 'expires_at':grant['expires_at'],
                'review_sha256':data.review_sha256, 'permission_created':True,
                'dispatch_started':False, 'production_change_authorized':False}
        except ValueError:
            raise HTTPException(422, 'Bounded response execution consent required') from None

    @app.get('/software-improvements/{proposal_id}/inspections')
    def software_inspection_history(proposal_id: str, limit: int = 50, current=Depends(actor)):
        if not 1 <= limit <= 100:
            raise HTTPException(422, 'Bounded software inspection history required')
        return software_checks.history(current, proposal_id, limit)

    @app.get('/software-improvements/{proposal_id}/reviews')
    def software_review_history(proposal_id: str, limit: int = 50, current=Depends(actor)):
        if not 1 <= limit <= 100:
            raise HTTPException(422, 'Bounded software review history required')
        return improvements.reviews(current, proposal_id, limit)

    @app.post('/software-improvements/{proposal_id}/reviews', status_code=201)
    def review_software_improvement(proposal_id: str, data: SoftwareReviewInput, current=Depends(actor)):
        try:
            return improvements.review(current, proposal_id, **data.model_dump())
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(400, 'Invalid software review or changed request key')

    @app.get("/records/{record_id}")
    def get_record(record_id: str, user=Depends(actor)):
        try:
            return control.get_record(user, record_id)
        except AccessDenied:
            raise HTTPException(404, "Record unavailable")

    @app.get('/records/{record_id}/strategy-review')
    def record_strategy_review(record_id: str, user=Depends(actor)):
        from .retrospectives import Retrospectives
        try:
            program=control.owned_research_program(user,record_id)
            value=Retrospectives(engine).strategy_review(user,program,limit=20)
            from .report_links import ReportLinks
            value['platform_feedback']=ReportLinks(engine).program_feedback(user,program)
            value['recommendations'].extend(value['platform_feedback']['recommendations'])
            if len(json.dumps(value,ensure_ascii=False).encode('utf-8'))>524288:
                raise ValueError('Review exceeds private-view limit')
            return value
        except AccessDenied:
            raise HTTPException(404,'Investigation review unavailable') from None
        except ValueError:
            raise HTTPException(422,'Investigation review unavailable') from None

    @app.get("/records/{record_id}/evidence")
    def finding_evidence(record_id: str, user=Depends(actor)):
        try:
            return control.finding_evidence(user, record_id,
                latest_only=bool(getattr(app.state,'private_dashboard_preview',False)))
        except AccessDenied:
            raise HTTPException(404, "Finding unavailable")
        except ValueError as exc:
            raise HTTPException(422, str(exc))

    @app.get('/records/{record_id}/dependency-advisory-research')
    def retained_dependency_advisory_research(record_id: str, user=Depends(actor)):
        from .repository_advisories import RepositoryAdvisories
        try:
            return RepositoryAdvisories(engine).read(user,record_id)
        except AccessDenied:
            raise HTTPException(403,'Private retained advisory research unavailable')

    @app.get('/records/{record_id}/dependency-advisory-context')
    def dependency_advisory_context(record_id: str, snapshot_id: str, user=Depends(actor)):
        from .advisory_snapshots import AdvisorySnapshots
        try:
            return AdvisorySnapshots(engine).dependency_context(user, record_id, snapshot_id)
        except AccessDenied:
            raise HTTPException(403, 'Private dependency advisory context unavailable')
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            raise HTTPException(422, 'Captured dependency or advisory metadata incompatible')

    @app.post('/records/{record_id}/advisory-evaluation')
    def advisory_evaluation(record_id: str, body: EvaluationInput, user=Depends(actor)):
        try:
            record = control.get_record(user, record_id)
            if record['kind'] != 'investigation' or record['owner_id'] != user['id']:
                raise AccessDenied('Owned investigation required')
            if (not isinstance(record['payload'], dict)
                    or record['payload'].get('owner_id') != record['owner_id']
                    or record['payload'].get('program_id') != record['program_id']):
                raise ValueError('Investigation scope differs')
            return evaluate_investigation(record['payload'], body.model_dump())
        except AccessDenied:
            raise HTTPException(404, 'Investigation unavailable')
        except (ValueError, TypeError, KeyError):
            raise HTTPException(422, 'Investigation or reviewed benchmark is incompatible')

    @app.post('/records/{record_id}/advisory-evaluations', status_code=201)
    def save_evaluation(record_id: str, body: SavedEvaluationInput, user=Depends(actor)):
        try:
            return evaluations.save(user, record_id, body.benchmark.model_dump(), body.request_key)
        except AccessDenied:
            raise HTTPException(404, 'Evaluation unavailable')
        except (ValueError, TypeError, KeyError):
            raise HTTPException(422, 'Evaluation input incompatible or key already used')

    @app.get('/records/{record_id}/advisory-evaluations')
    def evaluation_history(record_id: str, user=Depends(actor)):
        return evaluations.history(user, record_id)

    @app.post('/advisory-evaluations/compare')
    def compare_evaluations(body: EvaluationComparisonInput, user=Depends(actor)):
        try:
            return evaluations.compare(user, body.baseline_id, body.candidate_id)
        except AccessDenied:
            raise HTTPException(404, 'Evaluation unavailable')
        except ValueError:
            raise HTTPException(422, 'Evaluations have incompatible comparison boundaries')

    @app.get("/records/{record_id}/reviews")
    def review_history(record_id: str, user=Depends(actor)):
        return reviews.history(user, record_id)

    @app.post("/records/{record_id}/reviews", status_code=201)
    def assess(record_id: str, data: ReviewInput, user=Depends(actor)):
        try:
            return reviews.assess(user, record_id, data.observation_id, data.decision,
                data.rationale, data.request_key, data.duplicate_finding_id)
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(400, "Assessment input or evidence reference invalid")

    @app.get("/records/{record_id}/grants")
    def list_grants(record_id: str, user=Depends(actor)):
        return control.list_grants(user, record_id)

    @app.post("/records/{record_id}/grants", status_code=204)
    def grant(record_id: str, data: GrantInput, user=Depends(actor)):
        control.grant(user, record_id, data.user_id)

    @app.delete("/records/{record_id}/grants/{user_id}", status_code=204)
    def revoke(record_id: str, user_id: str, user=Depends(actor)):
        control.revoke(user, record_id, user_id)

    @app.get("/healthz")
    def health(user=Depends(actor)):
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
        except Exception:
            raise HTTPException(503, "Database unavailable")
        return {"database": "ok", "research_engine": "not_configured"}

    @app.get('/repository-authorizations')
    def repository_authorization_history(user=Depends(actor)):
        return queue.list_repository_authorizations(user)

    @app.get("/jobs")
    def list_jobs(user=Depends(actor)):
        return queue.list_jobs(user)

    @app.get("/owned-test-jobs")
    def list_owned_test_jobs(user=Depends(actor)):
        if user.get('role') != 'owner':
            raise HTTPException(403, 'Owner access required')
        from .owned_test_jobs import owned_test_job_list
        dispatcher = app.state.owned_test_job_dispatcher
        worker_status, report_store_status = (
            dispatcher.dispatch_status() if dispatcher is not None
            else (getattr(app.state, 'owned_test_worker_status', 'not_configured'),
                  getattr(app.state, 'owned_test_report_store_status',
                          'not_configured')))
        latest_runs = (dispatcher.latest_run_summaries()
                       if dispatcher is not None else {})
        return owned_test_job_list(
            worker_status=worker_status,
            report_store_status=report_store_status,
            latest_runs=latest_runs,
            available_job_ids=(dispatcher.registered_job_ids
                               if dispatcher is not None else None))

    @app.post('/owned-test-jobs/{job_id}/runs', status_code=202)
    def run_owned_test_job(job_id: str, user=Depends(actor)):
        if user.get('role') != 'owner':
            raise HTTPException(403, 'Owner access required')
        dispatcher = app.state.owned_test_job_dispatcher
        if dispatcher is None or not dispatcher.configured:
            raise HTTPException(503, 'Owned-test scanner runtime unavailable')
        from .owned_test_dispatch import OwnedTestDispatchDenied
        try:
            return dispatcher.dispatch_for_owner(job_id, owner_id=user['id'])
        except OwnedTestDispatchDenied as exc:
            message = str(exc)
            status = 503 if 'not configured' in message or 'unavailable' in message else 409
            raise HTTPException(status, message)

    @app.get('/owned-test-runs/{run_id}')
    def read_owned_test_run(run_id: str, user=Depends(actor)):
        if user.get('role') != 'owner':
            raise HTTPException(403, 'Owner access required')
        dispatcher = app.state.owned_test_job_dispatcher
        if dispatcher is None:
            raise HTTPException(503, 'Owned-test report store unavailable')
        from .owned_test_dispatch import OwnedTestDispatchDenied
        try:
            return dispatcher.read(run_id, owner_id=user['id'])
        except OwnedTestDispatchDenied as exc:
            raise HTTPException(404, str(exc))

    @app.get('/configuration-jobs')
    def configuration_job_history(user=Depends(actor)):
        from .configuration_registry import ConfigurationRegistry
        return ConfigurationRegistry(engine).list_jobs(user)

    @app.get('/configuration-schedules')
    def configuration_schedule_history(user=Depends(actor)):
        from .configuration_scheduler import ConfigurationScheduler
        return ConfigurationScheduler(engine).list_schedules(user)

    @app.post("/jobs", status_code=202)
    def enqueue(data: JobInput, user=Depends(owner)):
        return {"job_id": queue.enqueue(user, data.authorization_id, data.dedupe_key)}

    @app.post('/model-jobs', status_code=202)
    def enqueue_model(data: ModelJobInput, user=Depends(owner)):
        return {'job_id': queue.enqueue(user, data.authorization_id, data.dedupe_key,
            price_policy_id=data.price_policy_id)}

    @app.post("/records/{finding_id}/controlled-report", status_code=201)
    def controlled_report(finding_id: str, data: ControlledReportInput, user=Depends(actor)):
        try:
            return ControlledReporting(engine).approve(user, finding_id, **data.model_dump())
        except AccessDenied:
            raise
        except ValueError as exc:
            raise HTTPException(422, str(exc))

    @app.get("/records/{report_id}/revisions")
    def report_revision_history(report_id: str, before_revision: Optional[int] = None, user=Depends(actor)):
        try:
            return ControlledReporting(engine).history(user, report_id, before_revision=before_revision,
                metadata_only=bool(getattr(app.state,'private_dashboard_preview',False)))
        except AccessDenied:
            raise
        except ValueError as exc:
            raise HTTPException(422, str(exc))

    @app.get('/records/{report_id}/document')
    def report_document(report_id: str, revision: Optional[int] = None, user=Depends(actor)):
        try:
            return ControlledReporting(engine).document(user, report_id, revision=revision)
        except AccessDenied:
            raise
        except ValueError as exc:
            raise HTTPException(422, str(exc))

    @app.get('/records/{report_id}/platform-draft')
    def platform_draft(report_id: str, platform: str, revision: Optional[int] = None, user=Depends(actor)):
        try:
            return ControlledReporting(engine).platform_draft(user, report_id, platform=platform, revision=revision)
        except AccessDenied:
            raise
        except ValueError as exc:
            raise HTTPException(422, str(exc))

    @app.get('/report-deliveries')
    def report_delivery_history(user=Depends(actor)):
        from .report_delivery import ReportDelivery
        return ReportDelivery(engine).history(user)

    @app.get('/report-deliveries/{attempt_id}')
    def report_delivery_status(attempt_id: str, user=Depends(actor)):
        from .report_delivery import ReportDelivery
        return ReportDelivery(engine).status(user,attempt_id)

    @app.get('/spending/approvals')
    def approved_budgets(user=Depends(actor)):
        return Spending(engine).approved_history(user)

    @app.post('/records/{report_id}/platform-links', status_code=201)
    def review_report_link(report_id: str, data: ReportLinkInput, user=Depends(actor)):
        try:
            return ReportLinks(engine).review(user, report_id, **data.model_dump())
        except AccessDenied:
            raise
        except ValueError as exc:
            raise HTTPException(422, str(exc))

    @app.get('/records/{report_id}/platform-links')
    def report_link_history(report_id: str, limit: int = 50, user=Depends(actor)):
        try:
            return ReportLinks(engine).history(user, report_id, limit)
        except AccessDenied:
            raise
        except ValueError as exc:
            raise HTTPException(422, str(exc))

    @app.delete('/records/{report_id}/platform-links/{link_id}', status_code=204)
    def revoke_report_link(report_id: str, link_id: str, user=Depends(actor)):
        try:
            ReportLinks(engine).revoke(user, report_id, link_id)
        except AccessDenied:
            raise
        except ValueError as exc:
            raise HTTPException(422, str(exc))

    @app.post('/spending/approvals', status_code=201)
    def approve_budget(data: BudgetInput, user=Depends(actor)):
        if user['role'] != 'owner':
            raise AccessDenied('Budget approval requires owner')
        fields = data.model_dump()
        owner_id = fields.pop('owner_id')
        try:
            fields['expires_at'] = datetime.fromisoformat(fields['expires_at'].replace('Z', '+00:00'))
            return {'id': Spending(engine).approve(user['id'], owner_id, **fields)}
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(400, 'Budget terms or expiry invalid')

    @app.post('/spending/approvals/{budget_id}/revoke', status_code=204)
    def revoke_budget(budget_id: str, user=Depends(actor)):
        if user['role'] != 'owner':
            raise AccessDenied('Budget revocation requires owner')
        Spending(engine).revoke(user['id'], budget_id)

    @app.get("/spending")
    def spending_history(limit: int = Query(200, ge=1, le=200),
                         budget_offset: int = Query(0, ge=0, le=1000000),
                         reservation_offset: int = Query(0, ge=0, le=1000000), user=Depends(actor)):
        return Spending(engine).history(user,limit=limit,budget_offset=budget_offset,
                                       reservation_offset=reservation_offset)

    @app.get('/model-egress')
    def model_egress(user=Depends(actor)):
        return ModelEgress(engine).history(user)

    @app.get('/model-costs')
    def model_costs(user=Depends(actor)):
        return ModelPrices(engine).history(user)

    @app.get('/discovery')
    def discovery_history(limit: int = 50, user=Depends(actor)):
        try:
            return DiscoveryAccess(engine).history(user, limit)
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422, 'Invalid discovery history limit')

    @app.get('/opportunities')
    def opportunity_inventory(limit: int = 50, after_handle: Optional[str] = None,
                              catalog_id: Optional[str] = None, max_age_seconds: int = 86400, user=Depends(actor)):
        try:
            return Opportunities(engine).list(user, limit, after_handle=after_handle, catalog_id=catalog_id,
                max_age_seconds=max_age_seconds)
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422, 'Invalid inventory bounds or catalog continuation; restart browsing')

    @app.get('/discovery/scheduling')
    def discovery_scheduling(limit: int = 50, user=Depends(actor)):
        try:
            return DiscoveryQueue(engine).history(user, limit)
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422, 'Invalid discovery scheduling limit')

    @app.get('/discovery/schedules/{schedule_id}/program-review')
    def named_discovery_schedule_review(schedule_id: str, user=Depends(actor)):
        return DiscoveryQueue(engine).review_named_program(user, schedule_id)

    @app.post('/discovery/schedules/{schedule_id}/disable', status_code=204)
    def disable_discovery_schedule(schedule_id: str, user=Depends(actor)):
        DiscoveryQueue(engine).disable(user, schedule_id)

    @app.get('/discovery/schedules/{schedule_id}/collection-status')
    def named_program_collection_status(schedule_id: str, user=Depends(actor)):
        from .discovery_program_approval import collection_status
        return collection_status(engine, user, schedule_id)

    @app.post('/discovery/schedules/{schedule_id}/program-review/approve')
    def approve_named_program_review(schedule_id: str, body: NamedProgramApprovalInput, user=Depends(actor)):
        from .discovery_program_approval import approve
        try:
            return approve(engine, user, schedule_id, **body.model_dump())
        except ValueError:
            raise HTTPException(422, 'Invalid bounded program review approval')

    @app.get('/opportunities/{platform_id}')
    def opportunity_detail(platform_id: str, limit: int = 20, max_age_seconds: int = 86400, user=Depends(actor)):
        try:
            return Opportunities(engine).detail(user, platform_id, limit, max_age_seconds=max_age_seconds)
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422, 'Invalid opportunity identity or history limit')

    @app.get('/opportunities/{platform_id}/snapshots/{snapshot_id}/pages/{request_id}')
    def opportunity_snapshot_page(platform_id: str, snapshot_id: str, request_id: str, user=Depends(actor)):
        return Opportunities(engine).page(user, platform_id, snapshot_id, request_id)

    @app.get('/opportunities/{platform_id}/review-proposal')
    def program_review_proposal(platform_id: str, max_requests: int = 10,
                               retention_seconds: int = 86400, user=Depends(actor)):
        try:
            return Opportunities(engine).prepare_program_review(user, platform_id,
                max_requests=max_requests, retention_seconds=retention_seconds)
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422, 'Invalid program review proposal bounds')

    @app.post('/financial-source-reviews')
    def financial_source_review(body: FinancialSourceReviewInput,user=Depends(actor)):
        from .financial_review import FinancialReview
        try:
            return FinancialReview(engine).review(user,**body.model_dump())
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422,'Invalid financial-source assessment or current reference')

    @app.get('/financial-source-reviews')
    def financial_source_review_history(run_id: Optional[str] = None,object_sha256: Optional[str] = None,limit: int = 20,user=Depends(actor)):
        from .financial_review import FinancialReview
        try:
            return FinancialReview(engine).history(user,run_id=run_id,object_sha256=object_sha256,limit=limit)
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422,'Invalid financial-source assessment history')

    @app.post('/financial-source-reviews/{review_id}/revoke')
    def revoke_financial_source_review(review_id: str,user=Depends(actor)):
        from .financial_review import FinancialReview
        try:
            FinancialReview(engine).revoke(user,review_id)
            return {'revoked':True}
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422,'Invalid financial-source assessment reference')

    @app.get('/financial-observations')
    def financial_observations(limit: int = 20, user=Depends(actor)):
        from .financial_observations import FinancialObservations
        try:
            return FinancialObservations(engine).history(user, limit)
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422, 'Invalid financial history limit')

    @app.get('/financial-source-summary')
    def financial_source_summary(request: Request, user=Depends(actor)):
        if request.query_params:
            raise HTTPException(422,'Financial summary accepts no filters or account override')
        from .financial_summary import summarize
        return summarize(engine,user)

    @app.get('/financial-reconciliations')
    def financial_reconciliations(request: Request, limit: int = 20, user=Depends(actor)):
        if (set(request.query_params)-{'limit'} or len(request.query_params.getlist('limit'))>1):
            raise HTTPException(422,'Reconciliation history accepts only one bounded limit')
        from .reconciliation_store import ReconciliationStore
        try:
            result=ReconciliationStore(engine).history(user,limit,summary_only=True)
            if len(json.dumps(result,separators=(',',':')).encode())>524288:
                raise ValueError('Reconciliation response bound exceeded')
            return result
        except ValueError:
            raise HTTPException(422,'Invalid reconciliation history bounds')

    @app.get('/financial-observations/{run_id}')
    def financial_observation_detail(run_id: str, offset: int = 0, limit: int = 50, user=Depends(actor)):
        from .financial_observations import FinancialObservations
        try:
            return FinancialObservations(engine).detail(user, run_id, offset=offset, limit=limit)
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422, 'Invalid financial observation page')

    @app.get('/bugcrowd-catalogs')
    def bugcrowd_catalogs(limit: int = 20, user=Depends(actor)):
        from .bugcrowd_catalogs import BugcrowdCatalogs
        try:
            return BugcrowdCatalogs(engine).history(user, limit)
        except ValueError:
            raise HTTPException(422, 'Invalid catalog history limit')

    @app.get('/bugcrowd-catalogs/{run_id}')
    def bugcrowd_catalog_detail(run_id: str, offset: int = 0, limit: int = 50, user=Depends(actor)):
        from .bugcrowd_catalogs import BugcrowdCatalogs
        try:
            return BugcrowdCatalogs(engine).detail(user, run_id, offset=offset, limit=limit)
        except ValueError:
            raise HTTPException(422, 'Invalid catalog page')

    @app.get('/yeswehack-catalogs')
    def yeswehack_catalogs(limit: int = 20, user=Depends(actor)):
        from .yeswehack_catalogs import YesWeHackCatalogs
        try:
            return YesWeHackCatalogs(engine).history(user, limit)
        except ValueError:
            raise HTTPException(422, 'Invalid catalog history limit')

    @app.get('/yeswehack-catalogs/{run_id}')
    def yeswehack_catalog_detail(run_id: str, offset: int = 0, limit: int = 50, user=Depends(actor)):
        from .yeswehack_catalogs import YesWeHackCatalogs
        try:
            return YesWeHackCatalogs(engine).detail(user, run_id, offset=offset, limit=limit)
        except ValueError:
            raise HTTPException(422, 'Invalid catalog page')

    @app.get('/yeswehack-catalogs/{run_id}/review-context')
    def yeswehack_policy_review_context(run_id: str, user=Depends(actor)):
        from .yeswehack_catalogs import YesWeHackCatalogs
        try:
            return YesWeHackCatalogs(engine).review_context(user, run_id)
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422, 'Invalid named program reference')

    @app.post('/yeswehack-catalogs/{run_id}/reviews')
    def yeswehack_policy_review(run_id: str, body: YesWeHackPolicyReviewInput, user=Depends(actor)):
        from .yeswehack_policy_review import YesWeHackPolicyReview
        try:
            return YesWeHackPolicyReview(engine).assess(user, run_id, **body.model_dump())
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422, 'Invalid named policy review')

    @app.get('/yeswehack-programs/{program_id}/reviews')
    def yeswehack_policy_review_history(program_id: str, limit: int = 20, user=Depends(actor)):
        from .yeswehack_policy_review import YesWeHackPolicyReview
        try:
            return YesWeHackPolicyReview(engine).history(user, program_id, limit)
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422, 'Invalid policy review history')

    @app.get('/yeswehack-programs/{program_id}/review-status')
    def yeswehack_policy_review_status(program_id: str, user=Depends(actor)):
        from .yeswehack_policy_review import YesWeHackPolicyReview
        try:
            return YesWeHackPolicyReview(engine).status(user, program_id)
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422, 'Invalid named program reference')

    @app.get('/bugcrowd-policies')
    def bugcrowd_policies(limit: int = 20, user=Depends(actor)):
        from .bugcrowd_policies import BugcrowdPolicies
        try:
            return BugcrowdPolicies(engine).history(user, limit)
        except ValueError:
            raise HTTPException(422, 'Invalid policy history limit')

    @app.get('/bugcrowd-policies/{run_id}')
    def bugcrowd_policy_detail(run_id: str, offset: int = 0, limit: int = 10, max_age_seconds: int = 86400, user=Depends(actor)):
        from .bugcrowd_policies import BugcrowdPolicies
        try:
            return BugcrowdPolicies(engine).detail(user, run_id, offset=offset, limit=limit, max_age_seconds=max_age_seconds)
        except ValueError:
            raise HTTPException(422, 'Invalid policy page')

    @app.get('/bugcrowd-programs/{program_id}/reviews')
    def bugcrowd_review_history(program_id: str, limit: int = 20, user=Depends(actor)):
        from .bugcrowd_policy_review import BugcrowdPolicyReview
        try:
            service = BugcrowdPolicyReview(engine)
            return {'reviews':service.history(user, program_id, limit),
                'assessment':service.status(user, program_id)}
        except ValueError:
            raise HTTPException(422, 'Invalid policy review identity or limit')

    @app.post('/bugcrowd-policies/{run_id}/reviews', status_code=201)
    def bugcrowd_review(run_id: str, data: BugcrowdPolicyReviewInput, user=Depends(actor)):
        from .bugcrowd_policy_review import BugcrowdPolicyReview
        try:
            return BugcrowdPolicyReview(engine).assess(user, run_id, **data.model_dump())
        except ValueError:
            raise HTTPException(422, 'Invalid policy assessment or replay')

    @app.get('/intigriti-catalogs')
    def intigriti_catalogs(limit: int = 20, user=Depends(actor)):
        from .intigriti_catalogs import IntigritiCatalogs
        try:
            return IntigritiCatalogs(engine).history(user, limit)
        except ValueError:
            raise HTTPException(422, 'Invalid catalog history limit')

    @app.get('/intigriti-catalogs/{run_id}')
    def intigriti_catalog_detail(run_id: str, offset: int = 0, limit: int = 50, user=Depends(actor)):
        from .intigriti_catalogs import IntigritiCatalogs
        try:
            return IntigritiCatalogs(engine).detail(user, run_id, offset=offset, limit=limit)
        except ValueError:
            raise HTTPException(422, 'Invalid catalog page')

    @app.get('/intigriti-policies')
    def intigriti_policies(limit: int = 20, user=Depends(actor)):
        from .intigriti_policies import IntigritiPolicies
        try:
            return IntigritiPolicies(engine).history(user, limit)
        except ValueError:
            raise HTTPException(422, 'Invalid policy history limit')

    @app.get('/intigriti-policies/{run_id}')
    def intigriti_policy_detail(run_id: str, max_age_seconds: int = 86400, user=Depends(actor)):
        from .intigriti_policies import IntigritiPolicies
        try:
            return IntigritiPolicies(engine).detail(user, run_id, max_age_seconds=max_age_seconds)
        except ValueError:
            raise HTTPException(422, 'Invalid policy identity')

    @app.get('/intigriti-programs/{program_id}/reviews')
    def intigriti_review_history(program_id: str, limit: int = 20, user=Depends(actor)):
        from .intigriti_policy_review import IntigritiPolicyReview
        try:
            service = IntigritiPolicyReview(engine)
            return {'reviews':service.history(user, program_id, limit),
                'assessment':service.status(user, program_id)}
        except ValueError:
            raise HTTPException(422, 'Invalid policy review identity or limit')

    @app.post('/intigriti-policies/{run_id}/reviews', status_code=201)
    def intigriti_review(run_id: str, data: IntigritiPolicyReviewInput, user=Depends(actor)):
        from .intigriti_policy_review import IntigritiPolicyReview
        try:
            return IntigritiPolicyReview(engine).assess(user, run_id, **data.model_dump())
        except ValueError:
            raise HTTPException(422, 'Invalid policy assessment or replay content')

    @app.get('/platform-report-observations')
    def platform_report_observations(limit: int = 100,
            platform: str = Query(default="hackerone", pattern="^(hackerone|yeswehack)$"),
            user=Depends(actor)):
        from .platform_reports import PlatformReports
        try:
            return PlatformReports(engine).history(user, limit, platform=platform)
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422, 'Invalid report history limit')

    @app.get('/inventory-retention')
    def inventory_retention_history(user=Depends(actor)):
        from .inventory_retention import InventoryRetention
        return InventoryRetention(engine).history(user)

    @app.get('/opportunities/{platform_id}/reviews')
    def program_review_history(platform_id: str, limit: int = 20, user=Depends(actor)):
        try:
            service = OpportunityReview(engine)
            return {'reviews':service.history(user, platform_id, limit), 'assessment':service.status(user, platform_id)}
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422, 'Invalid program review identity or limit')

    @app.get('/programme-review-preparations')
    def programme_review_preparations(user=Depends(actor)):
        return OpportunityReview(engine).preparations(user)

    @app.get('/opportunities/{platform_id}/snapshots/{snapshot_id}/review-preparation')
    def program_review_preparation(platform_id: str, snapshot_id: str, user=Depends(actor)):
        try:
            return OpportunityReview(engine).prepare(user,platform_id,snapshot_id)
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422,'Invalid programme preparation reference')

    @app.get('/opportunities/{platform_id}/snapshots/{snapshot_id}/policy')
    def program_policy_page(platform_id: str, snapshot_id: str,
            page: int = Query(default=1, ge=1, le=66), user=Depends(actor)):
        try:
            return OpportunityReview(engine).policy_page(user, platform_id, snapshot_id, page=page)
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422, 'Invalid retained policy page reference')

    @app.get('/opportunities/{platform_id}/snapshots/{snapshot_id}/scope-evidence')
    def program_scope_page(platform_id: str, snapshot_id: str,
            resource: str = Query(default='structured_scopes'),
            page: int = Query(default=1, ge=1, le=10000), user=Depends(actor)):
        try:
            return OpportunityReview(engine).scope_page(user, platform_id, snapshot_id,
                resource=resource, page=page)
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422, 'Invalid retained scope page reference')

    @app.post('/opportunities/{platform_id}/reviews', status_code=201)
    def program_review(platform_id: str, data: ProgramReviewInput, user=Depends(actor)):
        try:
            return OpportunityReview(engine).assess(user, platform_id, **data.model_dump())
        except AccessDenied:
            raise
        except ValueError:
            raise HTTPException(422, 'Invalid program assessment or replay content')

    @app.get("/validation-jobs")
    def list_validation_jobs(user=Depends(actor)):
        return validation_queue.list_jobs(user)

    @app.post("/validation-jobs", status_code=202)
    def enqueue_validation(data: JobInput, user=Depends(owner)):
        return {"job_id": validation_queue.enqueue(user, data.authorization_id, data.dedupe_key)}

    @app.post("/validation-jobs/{job_id}/cancel", status_code=204)
    def cancel_validation(job_id: str, user=Depends(owner)):
        validation_queue.cancel(user, job_id)

    @app.post("/operations/pause", status_code=204)
    def pause(data: PauseInput, user=Depends(owner)):
        queue.pause(user, data.paused)

    @app.post("/jobs/{job_id}/cancel", status_code=204)
    def cancel(job_id: str, user=Depends(owner)):
        queue.cancel(user, job_id)

    @app.post("/operations/emergency-stop", status_code=204)
    def emergency_stop(data: StopInput, user=Depends(owner)):
        queue.emergency_stop(user, data.stopped)

    @app.get("/schedules")
    def list_schedules(user=Depends(actor)):
        return scheduler.list_schedules(user)

    @app.post("/schedules/{schedule_id}/disable", status_code=204)
    def disable_schedule(schedule_id: str, user=Depends(owner)):
        scheduler.disable(user, schedule_id)

    from .owned_web_probe_api import install_routes as install_owned_web_probe_routes
    install_owned_web_probe_routes(app, engine, actor)
    from .team_api import install_routes as install_team_routes
    install_team_routes(app, engine, actor)
    from .source_security_api import install_routes as install_source_security_routes
    install_source_security_routes(app, engine, actor)

    return app
