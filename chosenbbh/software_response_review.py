"""Operator-reviewed response terms; review never dispatches candidate code."""
from dataclasses import dataclass, field
import json
from .accounts import AccessDenied
from .software_comparison_review import ComparisonSource
from .software_review import MAX_REVIEW_BYTES
from .software_contracts import compare
from .software_probe import reviewed_requests
from .software_response_plan import prepare
from .software_response_consent import response_binding


@dataclass(frozen=True)
class ResponseSource:
    execution: ComparisonSource
    contract: dict
    requests: list
    _terms: str = field(init=False, repr=False)

    def __post_init__(self):
        if type(self.execution) is not ComparisonSource or len(self.execution.modules) != 1:
            raise ValueError('One operator-reviewed response fixture required')
        terms = json.dumps({'contract': self.contract, 'requests': self.requests}, allow_nan=False)
        if len(terms.encode()) > MAX_REVIEW_BYTES:
            raise ValueError('Bounded response terms required')
        frozen = json.loads(terms)
        compare(frozen['contract'], [], [])
        requests = reviewed_requests(frozen['requests'])
        if [r['id'] for r in requests] != [r['id'] for r in frozen['contract']['cases']]:
            raise ValueError('Ordered response contract and requests required')
        object.__setattr__(self, '_terms', terms)

    def review(self, engine, actor, proposal_id):
        source = self.execution
        if actor.get('role') != 'owner' or actor.get('id') != source.owner_id:
            raise AccessDenied('Owned response review unavailable')
        terms = json.loads(self._terms)
        plan, _, _ = prepare(engine, actor, proposal_id,
            source.source.repository, source.source.workspace_root,
            image=source.image, modules=source.modules, timeout_seconds=source.timeout_seconds,
            reviewed_tests=dict(source.reviewed_tests), **terms)
        binding = response_binding(plan)
        preview = {'version': 'software-response-consent-review-v1', 'plan': plan,
            'reviewed_tests': [{'path': name, 'content': data.decode('utf-8')}
                for name, data in sorted(source.reviewed_tests.items())],
            'review_sha256': plan['review_sha256'], 'permission_created': False,
            'dispatch_started': False, 'production_change_authorized': False}
        if len(json.dumps(preview, allow_nan=False).encode()) > MAX_REVIEW_BYTES:
            raise ValueError('Exact response review exceeds private review limit')
        return preview, binding

def source_from_environment(environment):
    """Optional protected JSON snapshot; malformed configuration fails startup."""
    path = environment.get('CHOSENBBH_SOFTWARE_RESPONSE_CONFIG_FILE')
    if path is None:
        return None
    from .software_review import ReviewSource
    import json
    from pathlib import Path
    from .openai_provider import read_private_file
    from .reasoning import _no_duplicate_keys
    try:
        value = json.loads(read_private_file(path, 65536), object_pairs_hook=_no_duplicate_keys,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        fields = {'version','owner_id','repository','workspace_root','reviewed_tests',
            'image','modules','timeout_seconds','contract','requests'}
        if (not isinstance(value,dict) or set(value)!=fields
                or value['version']!='software-response-source-v1'
                or not isinstance(value['reviewed_tests'],dict)
                or any(not isinstance(text,str) for text in value['reviewed_tests'].values())
                or not isinstance(value['modules'],list)):
            raise ValueError()
        return ResponseSource(ComparisonSource(value['owner_id'],
            ReviewSource(Path(value['repository']),Path(value['workspace_root'])),
            {name:text.encode('utf-8') for name,text in value['reviewed_tests'].items()},
            value['image'],tuple(value['modules']),value['timeout_seconds']),
            value['contract'],value['requests'])
    except (ValueError,TypeError,UnicodeError,RecursionError,OSError):
        raise ValueError('Private response configuration unavailable') from None
