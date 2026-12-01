"""Authenticated owner checkpoint routes; never an inline network dispatcher."""
from fastapi import Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, StrictBool
from .accounts import AccessDenied
from .report_checkpoint import ReportCheckpoint


class CheckpointInput(BaseModel):
    model_config = ConfigDict(extra='forbid')
    preview_sha256: str = Field(pattern='^[0-9a-f]{64}$')
    previewed_at: int = Field(strict=True, gt=0)
    expires_at: int = Field(strict=True, gt=0)
    request_key: str = Field(min_length=1, max_length=180, pattern='^[A-Za-z0-9_-]+$')
    human_review_confirmed: StrictBool


def install_routes(app, engine, actor, configuration):
    service = ReportCheckpoint(engine, configuration)

    @app.get('/records/{finding_id}/report-delivery-preview')
    def preview(finding_id: str, user=Depends(actor)):
        try:
            return service.preview(user, finding_id)
        except AccessDenied:
            if configuration is None:
                raise HTTPException(503, 'Report delivery is not configured on this server') from None
            raise HTTPException(403, 'Current owned evidence and configured delivery permission required') from None
        except (ValueError, KeyError, TypeError, AttributeError, IndexError):
            raise HTTPException(409, 'Report review is unavailable; refresh the finding') from None

    @app.post('/records/{finding_id}/report-delivery-approval', status_code=201)
    def approve(finding_id: str, body: CheckpointInput, user=Depends(actor)):
        try:
            return service.approve(user, finding_id, **body.model_dump())
        except AccessDenied:
            raise HTTPException(409, 'Review changed or permission unavailable; check existing delivery status') from None
        except (ValueError, KeyError, TypeError, AttributeError, IndexError):
            raise HTTPException(422, 'Exact report review and explicit human confirmation required') from None

    @app.get('/records/{finding_id}/report-delivery-status')
    def status(finding_id: str, request_key: str = Query(min_length=1, max_length=180, pattern='^[A-Za-z0-9_-]+$'), user=Depends(actor)):
        try:
            return service.status(user, finding_id, request_key)
        except AccessDenied:
            raise HTTPException(403, 'Owned delivery status unavailable') from None
        except (ValueError, KeyError, TypeError, AttributeError, IndexError):
            raise HTTPException(409, 'Delivery status is unavailable; no retry was started') from None
