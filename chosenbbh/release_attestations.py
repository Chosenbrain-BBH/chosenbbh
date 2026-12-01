"""Independent signed release-check evidence, not deployment permission."""
import base64
import hashlib
import json
import re
import uuid
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .improvements import REQUIRED_GATES

VERSION='independent-release-check-v1'
SCOPED_VERSION='independent-release-check-v2'
BOUND_VERSION='independent-release-check-v3'
FIELDS={'version','proposal_id','artifact_sha256','baseline_image','gate','outcome','issued_at','expires_at'}
SCOPED_FIELDS=FIELDS|{'check_profile','contract_sha256','observation_id'}
BOUND_FIELDS=SCOPED_FIELDS|{'baseline_evidence_sha256','baseline_revision','baseline_observation_expires_at'}

def canonical(payload):
    return json.dumps(payload,sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def verify(document, public_key, *, proposal_id, artifact_sha256, baseline_image, now):
    """Only operator-pinned keys are trusted; a document cannot supply its key.

    Candidate execution has no signing key. Checks must originate from the
    separate trusted verifier. Owner permission remains a separate release gate.
    """
    if type(document) is not dict or set(document)!={'payload','signature'}:
        raise ValueError('Exact signed check envelope required')
    p=document['payload']
    bound=type(p) is dict and p.get('version')==BOUND_VERSION
    scoped=type(p) is dict and p.get('version') in (SCOPED_VERSION,BOUND_VERSION)
    if scoped:
        try:
            if (set(p)!=(BOUND_FIELDS if bound else SCOPED_FIELDS) or p['gate']!='unit'
                    or p['check_profile']!='independent-fixed-helper-cases-v1'
                    or type(p['contract_sha256']) is not str
                    or not re.fullmatch('[0-9a-f]{64}',p['contract_sha256'])
                    or type(p['observation_id']) is not str
                    or str(uuid.UUID(p['observation_id']))!=p['observation_id']):
                raise ValueError()
        except (ValueError,KeyError,TypeError):
            raise ValueError('Exact scoped independent unit check required') from None
    if bound and (type(p['baseline_evidence_sha256']) is not str
            or not re.fullmatch('[0-9a-f]{64}',p['baseline_evidence_sha256'])
            or type(p['baseline_revision']) is not str or not re.fullmatch('[0-9a-f]{40}',p['baseline_revision'])
            or type(p['baseline_observation_expires_at']) is not int
            or type(p['issued_at']) is not int
            or not p['issued_at']<p['baseline_observation_expires_at']<=p['issued_at']+300
            or type(p['expires_at']) is not int or p['expires_at']>p['baseline_observation_expires_at']):
        raise ValueError('Unit receipt cannot outlive its exact baseline proof')
    if (type(p) is not dict or set(p)!=(BOUND_FIELDS if bound else SCOPED_FIELDS if scoped else FIELDS)
            or p['version']!=(BOUND_VERSION if bound else SCOPED_VERSION if scoped else VERSION)
            or p['proposal_id']!=proposal_id or p['artifact_sha256']!=artifact_sha256
            or p['baseline_image']!=baseline_image
            or type(p['gate']) is not str or p['gate'] not in REQUIRED_GATES or p['gate']=='owner_approval'
            or p['outcome'] not in ('passed','failed') or type(now) is not int
            or type(p['issued_at']) is not int or type(p['expires_at']) is not int
            or not 0<=p['issued_at']<=now<p['expires_at']<=p['issued_at']+3600
            or not isinstance(artifact_sha256,str) or not re.fullmatch('[0-9a-f]{64}',artifact_sha256)
            or not isinstance(baseline_image,str) or not re.fullmatch('sha256:[0-9a-f]{64}',baseline_image)):
        raise ValueError('Current exact artifact and baseline check required')
    try:
        if type(public_key) is not bytes or len(public_key)!=32 or type(document['signature']) is not str:
            raise ValueError()
        signature=base64.b64decode(document['signature'],validate=True)
        if len(signature)!=64 or base64.b64encode(signature).decode()!=document['signature']:raise ValueError()
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature,canonical(p))
    except (ValueError,InvalidSignature):
        raise ValueError('Independent check signature unavailable') from None
    return {'version':p['version'],'proposal_id':proposal_id,'artifact_sha256':artifact_sha256,
        'baseline_image':baseline_image,'gate':p['gate'],'outcome':p['outcome'],
        'evidence_sha256':hashlib.sha256(canonical(document)).hexdigest(),
        'expires_at':p['expires_at'],'deployment_authorized':False,
        **({key:p[key] for key in ('check_profile','contract_sha256','observation_id')} if scoped else {}),
        **({key:p[key] for key in ('baseline_evidence_sha256','baseline_revision','baseline_observation_expires_at')} if bound else {})}
