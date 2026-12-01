"""Trusted private consent templates; HTTP callers select opaque IDs only."""
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path
from .accounts import AccessDenied
from .development import _directory
from .engineering_configuration import _owner, _private_json
from .model_configuration import _uuid


@dataclass(frozen=True)
class ConsentCatalog:
    directory: Path
    entries: tuple = field(init=False, default=())

    def __post_init__(self):
        directory = _directory(self.directory, private=True)
        paths = list(islice(directory.iterdir(), 101))
        if len(paths) > 100:
            raise ValueError('Bounded private consent catalog required')
        entries = []
        for path in sorted(paths):
            identity = path.stem
            if path.name != identity+'.json' or not _uuid(identity):
                raise ValueError('Consent template UUID filename required')
            value = _private_json(path)
            if not isinstance(value, dict) or not _uuid(value.get('owner_id')):
                raise ValueError('Owned consent template required')
            entries.append((identity, value['owner_id'], path))
        object.__setattr__(self, 'directory', directory)
        object.__setattr__(self, 'entries', tuple(entries))

    def owned(self, engine, actor):
        if actor.get('role') != 'owner':
            raise AccessDenied('Owned engineering consent unavailable')
        _owner(engine, actor['id'])
        return tuple(entry for entry in self.entries if entry[1] == actor['id'])

    def path(self, engine, actor, identity):
        for entry in self.owned(engine, actor):
            if entry[0] == identity:
                return entry[2]
        raise AccessDenied('Owned engineering consent unavailable')
