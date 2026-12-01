"""Operator-configured paired consent review; HTTP never supplies code or paths."""
import re
from dataclasses import dataclass
from types import MappingProxyType
from .accounts import AccessDenied
from .software_review import ReviewSource, MAX_REVIEW_BYTES
from .software_comparison import comparison_binding
from .software_test_operator import prepare_comparison
from .software_sandbox import snapshot
from .model_configuration import _uuid


@dataclass(frozen=True)
class ComparisonSource:
    owner_id: str
    source: ReviewSource
    reviewed_tests: dict
    image: str
    modules: tuple
    timeout_seconds: int

    def __post_init__(self):
        if not _uuid(self.owner_id) or not isinstance(self.source, ReviewSource):
            raise ValueError('Owned trusted comparison source required')
        tests = dict(self.reviewed_tests)
        modules = tuple(self.modules)
        if any(not isinstance(value, bytes) for value in tests.values()):
            raise ValueError('Frozen reviewed test bytes required')
        snapshot(tests, modules)
        if (tests.get('tests/__init__.py') != b''
                or any(not name.startswith('tests/') for name in tests)
                or not isinstance(self.image,str) or not re.fullmatch(r'sha256:[0-9a-f]{64}',self.image)
                or type(self.timeout_seconds) is not int or not 1 <= self.timeout_seconds <= 120):
            raise ValueError('Exact bounded comparison runtime and test contract required')
        object.__setattr__(self, 'reviewed_tests', MappingProxyType(tests))
        object.__setattr__(self, 'modules', modules)

    def review(self, engine, actor, proposal_id):
        if actor.get('role') != 'owner' or actor.get('id') != self.owner_id:
            raise AccessDenied('Owned comparison source unavailable')
        plan, _, _ = prepare_comparison(engine, actor, proposal_id,
            self.source.repository, self.source.workspace_root,
            reviewed_tests=dict(self.reviewed_tests), image=self.image,
            modules=self.modules, timeout_seconds=self.timeout_seconds)
        contract = [{'path':name,'content':data.decode('utf-8')}
            for name,data in sorted(self.reviewed_tests.items())]
        if sum(len(data) for data in self.reviewed_tests.values()) > MAX_REVIEW_BYTES:
            raise ValueError('Reviewed contract exceeds private review limit')
        binding = comparison_binding(plan)
        return {'version':'software-comparison-consent-review-v1', 'plan':plan,
            'reviewed_tests':contract,
            'review_sha256':binding['comparison_plan_sha256'],
            'permission_created':False, 'dispatch_started':False,
            'production_change_authorized':False}, binding


def source_from_environment(environment):
    """Optional protected JSON snapshot; malformed configuration fails startup."""
    path = environment.get('CHOSENBBH_SOFTWARE_COMPARISON_CONFIG_FILE')
    if path is None:
        return None
    import json
    from pathlib import Path
    from .openai_provider import read_private_file
    from .reasoning import _no_duplicate_keys
    try:
        value = json.loads(read_private_file(path, 65536), object_pairs_hook=_no_duplicate_keys,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        fields = {'version','owner_id','repository','workspace_root','reviewed_tests',
            'image','modules','timeout_seconds'}
        if (not isinstance(value,dict) or set(value)!=fields
                or value['version']!='software-comparison-source-v1'
                or not isinstance(value['reviewed_tests'],dict)
                or any(not isinstance(text,str) for text in value['reviewed_tests'].values())
                or not isinstance(value['modules'],list)):
            raise ValueError()
        return ComparisonSource(value['owner_id'],
            ReviewSource(Path(value['repository']),Path(value['workspace_root'])),
            {name:text.encode('utf-8') for name,text in value['reviewed_tests'].items()},
            value['image'],tuple(value['modules']),value['timeout_seconds'])
    except (ValueError,TypeError,UnicodeError,RecursionError,OSError):
        raise ValueError('Private comparison configuration unavailable') from None
