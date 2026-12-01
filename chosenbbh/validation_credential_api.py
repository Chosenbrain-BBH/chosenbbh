"""Owner-only encrypted controlled-account connection; no secret readback."""
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from .accounts import AccessDenied, digest
from .database import validation_authorizations as approvals, yeswehack_validation_scope_bindings as bindings
from .database import validation_credential_bundles as bundles
from .validation_credentials import ValidationCredentials

MAX_CREDENTIAL_BYTES = 24 * 1024


class CredentialRoute(APIRoute):
    def get_route_handler(self):
        original = super().get_route_handler()

        async def bounded(request: Request):
            chunks = []; size = 0
            async for chunk in request.stream():
                size += len(chunk)
                if size > MAX_CREDENTIAL_BYTES:
                    raise HTTPException(413, 'Credential input exceeds supported limit')
                chunks.append(chunk)
            body = b''.join(chunks); sent = False

            async def receive():
                nonlocal sent
                if not sent:
                    sent = True
                    return {'type': 'http.request', 'body': body, 'more_body': False}
                return await request.receive()
            try:
                return await original(Request(request.scope, receive))
            except RequestValidationError:
                # Even an unknown JSON property name can contain a secret.
                raise HTTPException(422, 'Invalid controlled-account credential input') from None
        return bounded


class CredentialInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    owner_token: str = Field(strict=True, min_length=1, max_length=4096, repr=False)
    peer_token: str = Field(strict=True, min_length=1, max_length=4096, repr=False)
    owner_marker: str = Field(strict=True, min_length=24, max_length=128, repr=False)
    peer_marker: str = Field(strict=True, min_length=24, max_length=128, repr=False)
    expires_at: str = Field(strict=True, min_length=20, max_length=40)
    connection_approved: bool = Field(strict=True)


def install_routes(app, engine, actor, token, keys):
    service = ValidationCredentials(engine, keys) if keys is not None else None
    router = APIRouter(route_class=CredentialRoute)
    path = '/validation-authorizations/yeswehack/{authorization_id}/credentials'

    def owned(user, identifier):
        if user['role'] != 'owner':
            raise AccessDenied('Owner credential connection required')
        with engine.connect() as conn:
            row = conn.execute(select(approvals.c.id).join(bindings,
                bindings.c.authorization_id == approvals.c.id).where(
                approvals.c.id == identifier, approvals.c.owner_id == user['id'],
                approvals.c.approved_by == user['id'], bindings.c.owner_id == user['id'])).first()
        if not row:
            raise AccessDenied('Validation authorization unavailable')

    @router.get(path)
    def status(authorization_id: str, user=Depends(actor)):
        owned(user, authorization_id)
        with engine.connect() as conn:
            row = conn.execute(select(bundles.c.active, bundles.c.expires_at).where(
                bundles.c.authorization_id == authorization_id,
                bundles.c.owner_id == user['id'])).mappings().first()
        return {'version': 'controlled-account-connection-v1', 'authorization_id': authorization_id,
            'connection_available': service is not None, 'recorded_active': bool(row and row['active']),
            'expires_at': row['expires_at'] if row else None}

    @router.post(path, status_code=204)
    def connect(authorization_id: str, data: CredentialInput, user=Depends(actor), value=Depends(token)):
        owned(user, authorization_id)
        if service is None:
            raise HTTPException(503, 'Protected credential storage is not configured')
        if data.connection_approved is not True:
            raise HTTPException(422, 'Explicit credential connection confirmation required')
        try:
            expiry = datetime.fromisoformat(data.expires_at[:-1] + '+00:00'
                if data.expires_at.endswith('Z') else data.expires_at)
            service.provision(user['id'], authorization_id, owner_token=data.owner_token,
                peer_token=data.peer_token, owner_marker=data.owner_marker.encode('utf-8'),
                peer_marker=data.peer_marker.encode('utf-8'), expires_at=expiry,
                session_digest=digest(value))
        except AccessDenied:
            raise
        except (ValueError, UnicodeError):
            raise HTTPException(422, 'Invalid controlled-account credential input') from None

    @router.post(path + '/revoke', status_code=204)
    def revoke(authorization_id: str, user=Depends(actor), value=Depends(token)):
        owned(user, authorization_id)
        if service is None:
            raise HTTPException(503, 'Protected credential storage is not configured')
        service.revoke(user['id'], authorization_id, session_digest=digest(value))

    app.include_router(router)
