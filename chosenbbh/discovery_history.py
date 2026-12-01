"""Read-only historical commitments, never an execution-authorization fallback."""
from sqlalchemy import select
from .accounts import AccessDenied
from .database import discovery_approval_versions
from .discovery_access import _binding, _configuration


def approval_version(conn, *, approval_id, owner_id, approved_by, configuration,
                     expires_at, binding_sha256, recorded_binding_sha256):
    try:
        _configuration(configuration)
        if _binding(owner_id, approved_by, configuration, expires_at) != binding_sha256:
            raise ValueError()
        if recorded_binding_sha256 == binding_sha256:
            return configuration, expires_at, binding_sha256
        # Rotation history is deliberately restricted to the Apps reader profile.
        from .discovery_access import YESWEHACK_APPS_REPORT_PROFILE
        if configuration['profile'] != YESWEHACK_APPS_REPORT_PROFILE:
            raise ValueError()
        previous = conn.execute(select(discovery_approval_versions).where(
            discovery_approval_versions.c.approval_id == approval_id,
            discovery_approval_versions.c.owner_id == owner_id,
            discovery_approval_versions.c.approved_by == approved_by,
            discovery_approval_versions.c.binding_sha256 == recorded_binding_sha256)).mappings().one_or_none()
        if not previous:
            raise ValueError()
        old = previous['configuration']; _configuration(old)
        if (old['profile'] != YESWEHACK_APPS_REPORT_PROFILE
                or _binding(owner_id, approved_by, old, previous['expires_at']) != recorded_binding_sha256):
            raise ValueError()
        # Every scope/retention/account term must be unchanged; expiry can shrink.
        keys = {'credential_sha256', 'credential_identifier_sha256'}
        if ({k:v for k,v in old.items() if k not in keys}
                != {k:v for k,v in configuration.items() if k not in keys}
                or expires_at > previous['expires_at']):
            raise ValueError()
        return old, previous['expires_at'], recorded_binding_sha256
    except (ValueError, TypeError, KeyError):
        raise AccessDenied('Historical approval commitment unavailable') from None
