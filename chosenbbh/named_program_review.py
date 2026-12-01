"""Once-only named HackerOne policy/scope review; never target testing."""
from sqlalchemy import select

from .accounts import AccessDenied
from .database import discovery_requests
from .discovery_access import _request
from .hackerone_discovery import DiscoveryRequest


def authorize_request(conn, owner_id, run_id, request, configuration):
    """Only allow the next receipt-bound step in the reviewed traversal."""
    from .opportunities import _run_pages
    proposal = configuration['program_review_proposal']
    handle = proposal['program_handle']
    if (type(request) is not DiscoveryRequest or request.handle != handle
            or request.resource not in {'program', 'structured_scopes', 'scope_exclusions'}):
        raise AccessDenied('Request is outside the named program review')
    has_requests = conn.execute(select(discovery_requests.c.id).where(
        discovery_requests.c.owner_id == owner_id, discovery_requests.c.run_id == run_id).limit(1)).first()
    rows = _run_pages(conn, owner_id, run_id) if has_requests else []
    if not rows:
        expected = DiscoveryRequest('program', handle)
    else:
        identities = [row for row in rows if row['payload']['resource'] == 'program']
        if (len(identities) != 1 or identities[0]['payload']['request'] != _request(DiscoveryRequest('program', handle))
                or len(identities[0]['payload']['objects']) != 1
                or identities[0]['payload']['objects'][0]['platform_id'] != proposal['platform_id']
                or any(row['payload']['program_handle'] != handle for row in rows)
                or any(row['payload']['resource'] == 'scope_exclusions' for row in rows)):
            raise AccessDenied('Named program traversal identity or terminal state differs')
        scopes = sorted((row for row in rows if row['payload']['resource'] == 'structured_scopes'),
            key=lambda row:row['payload']['request']['page'])
        if len(rows) != len(scopes) + 1:
            raise AccessDenied('Named program traversal contains unrelated pages')
        for number, row in enumerate(scopes, 1):
            if (row['payload']['request'] != _request(DiscoveryRequest('structured_scopes', handle, number, 100))
                    or number < len(scopes) and row['payload']['next_request'] != scopes[number]['payload']['request']):
                raise AccessDenied('Named program scope traversal has a gap or changed bounds')
        if not scopes:
            expected = DiscoveryRequest('structured_scopes', handle, size=100)
        elif scopes[-1]['payload']['next_request'] is not None:
            metadata = scopes[-1]['payload']['next_request']
            expected = DiscoveryRequest(metadata['resource'], metadata['handle'], metadata['page'], metadata['size'])
        else:
            expected = DiscoveryRequest('scope_exclusions', handle)
    if _request(request) != _request(expected):
        raise AccessDenied('Request must follow the exact named program continuation')
