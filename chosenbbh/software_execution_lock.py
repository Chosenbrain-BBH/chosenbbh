"""Host-local cooperative attempt locks. Lock files contain no source or credentials."""
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import stat
import uuid


class AttemptActive(RuntimeError):
    """The cooperating operator still holds this attempt's host lock."""


def canonical_attempt(value):
    if not isinstance(value, str) or str(uuid.UUID(value)) != value:
        raise ValueError('Canonical offline attempt identity required')
    return value


def _lock_directory():
    return Path('/run/user')/str(os.getuid())/'chosenbbh-offline-tests'


@contextmanager
def attempt_lock(identifier):
    canonical_attempt(identifier)
    root = _lock_directory()
    if not root.is_absolute() or root.resolve() != root:
        raise ValueError('Canonical private attempt lock directory required')
    root.mkdir(mode=0o700, exist_ok=True)
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    descriptor = None
    try:
        info = os.fstat(directory)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError('Private owned attempt lock directory required')
        descriptor = os.open(identifier+'.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600, dir_fd=directory)
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise ValueError('Private regular attempt lock required')
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise AttemptActive('Offline attempt operator is still active') from None
        yield
    finally:
        if descriptor is not None: os.close(descriptor)
        os.close(directory)
    # Retain the empty inode; unlinking could allow two locks for one attempt.
