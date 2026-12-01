"""Owner-confirmed controlled-read grants; no credentials or job creation."""
from datetime import datetime
from typing import Optional
from fastapi import Depends,HTTPException,APIRouter,Request,Query
from fastapi.routing import APIRoute
from pydantic import BaseModel,ConfigDict,Field
from .accounts import AccessDenied,digest
from sqlalchemy import select
from .database import validation_authorizations,yeswehack_validation_scope_bindings
from .policy import Authorization,canonical_origin
from .validation import METHOD
from .validation_approvals import ValidationApprovals

MAX_APPROVAL_BYTES=3*1024*1024

class ApprovalRoute(APIRoute):
    def get_route_handler(self):
        original=super().get_route_handler()
        async def bounded(request: Request):
            chunks=[];size=0
            async for chunk in request.stream():
                size+=len(chunk)
                if size>MAX_APPROVAL_BYTES:raise HTTPException(413,'Approval metadata exceeds supported limit')
                chunks.append(chunk)
            body=b''.join(chunks);sent=False
            async def receive():
                nonlocal sent
                if not sent:
                    sent=True
                    return {'type':'http.request','body':body,'more_body':False}
                return await request.receive()
            return await original(Request(request.scope,receive))
        return bounded

class StrictInput(BaseModel):
    model_config=ConfigDict(extra='forbid')

class ControlledPlanInput(StrictInput):
    owner_url: str=Field(strict=True,min_length=1,max_length=2000)
    peer_url: str=Field(strict=True,min_length=1,max_length=2000)
    owner_account_reference: str=Field(strict=True,min_length=1,max_length=2000)
    peer_account_reference: str=Field(strict=True,min_length=1,max_length=2000)
    owner_marker_sha256: str=Field(strict=True,pattern='^[0-9a-f]{64}$')
    peer_marker_sha256: str=Field(strict=True,pattern='^[0-9a-f]{64}$')
    expected_isolation_reference: str=Field(strict=True,min_length=1,max_length=2000)
    controlled_test_data_approved: bool=Field(strict=True)

class ScopeRuleInput(StrictInput):
    endpoint: str=Field(strict=True,min_length=1,max_length=2000)
    kind: str=Field(strict=True,pattern='^(exact_url|https_host|https_subdomains|https_path_prefix|not_http_asset)$')
    port: Optional[int]=Field(strict=True,ge=1,le=65535)
    disposition: str=Field(strict=True,pattern='^(in_scope|out_of_scope|not_applicable)$')

class YesWeHackScopeInput(StrictInput):
    platform: str=Field(strict=True,pattern='^yeswehack$')
    review_id: str=Field(strict=True,min_length=36,max_length=36)
    url_scope_observation_ids: dict[str,str]=Field(min_length=2,max_length=2)
    scope_rules: dict[str,ScopeRuleInput]=Field(min_length=1,max_length=1000)
    method_policy_reference: str=Field(strict=True,min_length=1,max_length=2000)
    restrictions_reviewed: bool=Field(strict=True)
    automated_controlled_read_permitted: bool=Field(strict=True)
    exact_url_scope_confirmed: bool=Field(strict=True)
    researcher_access_confirmed: bool=Field(strict=True)

class YesWeHackApprovalInput(StrictInput):
    program_id: str=Field(strict=True,min_length=1,max_length=200)
    policy_reference: str=Field(strict=True,min_length=1,max_length=2000)
    expires_at: str=Field(strict=True,min_length=20,max_length=40)
    approved: bool=Field(strict=True)
    plan: ControlledPlanInput
    scope_review: YesWeHackScopeInput
    request_key: str=Field(strict=True,min_length=1,max_length=200)

def install_routes(app,engine,actor,token):
    router=APIRouter(route_class=ApprovalRoute)
    @router.get('/validation-authorizations/yeswehack')
    def saved_yeswehack(program_id: Optional[str]=Query(default=None,min_length=1,max_length=200),
            offset: int=Query(default=0,ge=0,le=100000),user=Depends(actor)):
        if user['role']!='owner':raise AccessDenied('Owner approval required')
        with engine.connect() as conn:
            query=select(validation_authorizations).join(yeswehack_validation_scope_bindings,
                yeswehack_validation_scope_bindings.c.authorization_id==validation_authorizations.c.id).where(
                validation_authorizations.c.owner_id==user['id'],validation_authorizations.c.approved_by==user['id'],
                yeswehack_validation_scope_bindings.c.owner_id==user['id'])
            if program_id is not None:query=query.where(validation_authorizations.c.program_id==program_id)
            rows=conn.execute(query.order_by(validation_authorizations.c.id).offset(offset).limit(21)).mappings().all()
        # Recorded state permits revocation even when source/scope is held.
        # This readback does not claim current execution eligibility.
        return {'version':'yeswehack-saved-permissions-v1','program_id':program_id,'offset':offset,
            'more_available':len(rows)>20,'permissions':[{'authorization_id':row['id'],
                'program_id':row['program_id'],'active':row['active'],'expires_at':row['expires_at'],
                'policy_reference':row['policy_reference']} for row in rows[:20]]}
    @router.post('/validation-authorizations/yeswehack',status_code=201)
    def approve_yeswehack(data: YesWeHackApprovalInput,user=Depends(actor),value=Depends(token)):
        if user['role']!='owner':raise AccessDenied('Owner approval required')
        if data.approved is not True:raise HTTPException(422,'Explicit approval confirmation required')
        try:
            plan=data.plan.model_dump()
            authorization=Authorization(user['id'],data.program_id,
                frozenset(canonical_origin(plan[key]) for key in ('owner_url','peer_url')),
                frozenset({METHOD}),datetime.fromisoformat(data.expires_at[:-1]+'+00:00'
                    if data.expires_at.endswith('Z') else data.expires_at),data.policy_reference,True)
            identifier=ValidationApprovals(engine).approve(user['id'],authorization,plan,data.request_key,
                scope_review=data.scope_review.model_dump(),session_digest=digest(value))
        except AccessDenied:raise
        except ValueError:raise HTTPException(422,'Invalid controlled-read approval metadata')
        return {'version':'yeswehack-controlled-read-approval-v1','authorization_id':identifier,
            'method':METHOD,'job_enqueued':False,'submission_authorized':False}

    @router.post('/validation-authorizations/yeswehack/{authorization_id}/revoke',status_code=204)
    def revoke_yeswehack(authorization_id: str,user=Depends(actor),value=Depends(token)):
        if user['role']!='owner':raise AccessDenied('Owner approval required')
        with engine.connect() as conn:
            owned=conn.execute(select(validation_authorizations.c.id).join(yeswehack_validation_scope_bindings,
                yeswehack_validation_scope_bindings.c.authorization_id==validation_authorizations.c.id).where(
                validation_authorizations.c.id==authorization_id,validation_authorizations.c.owner_id==user['id'],
                validation_authorizations.c.approved_by==user['id'],yeswehack_validation_scope_bindings.c.owner_id==user['id'])).first()
        if not owned:raise AccessDenied('Validation authorization unavailable')
        ValidationApprovals(engine).revoke(user['id'],authorization_id,session_digest=digest(value))

    app.include_router(router)
