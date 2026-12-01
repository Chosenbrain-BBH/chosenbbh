"""Fixed source-language profiles, selected by persisted repository permission."""
from sqlalchemy import select
from .database import repository_language_approvals


def language(conn, authorization_id):
    value = conn.execute(select(repository_language_approvals.c.source_language).where(
        repository_language_approvals.c.authorization_id == authorization_id)).scalar_one_or_none()
    if value is None:return 'python'
    if value != 'go':raise ValueError('Unknown repository language profile')
    return value


def profile(source_language):
    if source_language == 'python':
        from .reasoning import profile_sha256, validate_request
    elif source_language == 'go':
        from .go_reasoning import profile_sha256, validate_request
    else:raise ValueError('Unknown model source profile')
    return profile_sha256(), validate_request
