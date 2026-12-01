"""Exact private staged-code review; reads text, never executes candidate code."""
from dataclasses import dataclass
from pathlib import Path
from .development import _directory
import difflib
import json
from .improvements import REQUIRED_GATES, digest
from .software_inspection import verified_snapshots, manifest

VERSION = 'staged-software-review-v1'
MAX_REVIEW_BYTES = 262144


def build(engine, actor, proposal_id, repository, workspace_root):
    proposal, artifact, baseline, candidate, target = verified_snapshots(
        engine, actor, proposal_id, repository, workspace_root)
    changes = []
    for item in artifact['files']:
        name = item['path']
        try:
            before = baseline[name]['content'].decode('utf-8') if name in baseline else ''
            after = candidate[name]['content'].decode('utf-8')
        except UnicodeError as exc:
            raise ValueError('Text review requires UTF-8 changed files') from exc
        if '\x00' in before or '\x00' in after:
            raise ValueError('Binary content is unavailable for text review')
        # Keep line endings and missing-final-newline content exact in the source fields.
        diff = ''.join(line if line.endswith('\n') else line + '\n\\ No newline at end of file\n'
            for line in difflib.unified_diff(before.splitlines(keepends=True),
                after.splitlines(keepends=True), fromfile='baseline/' + name,
                tofile='candidate/' + name))
        changes.append(dict(item, operation='modify' if name in baseline else 'add',
            baseline_text=before, candidate_text=after, unified_diff=diff))
    result = {'version': VERSION, 'proposal_id': proposal_id,
        'title': proposal['payload']['title'], 'problem': proposal['payload']['problem'],
        'expected_benefit': proposal['payload']['expected_benefit'],
        'benefit_status': 'proposed_not_measured',
        'baseline_verification': 'local_git_commit_not_verified_production_release',
        'baseline_commit': artifact['baseline_commit'], 'branch': artifact['branch'],
        'change_sha256': artifact['change_sha256'], 'artifact_sha256': digest(artifact),
        'baseline_manifest_sha256': digest(manifest(baseline)),
        'candidate_manifest_sha256': digest(manifest(candidate)),
        'changes': changes, 'checks_executed': ['staged_file_integrity'],
        'release_gates_satisfied': [], 'release_gates_pending': REQUIRED_GATES,
        'production_change_authorized': False, 'automatic_execution_authorized': False,
        'training_truth': False}
    if len(json.dumps(result, sort_keys=True, allow_nan=False).encode()) > MAX_REVIEW_BYTES:
        raise ValueError('Exact review exceeds size limit; no truncated review produced')
    # Recheck both authorization/state and file content after rendering.
    final_proposal, final_artifact, _, final_candidate, _ = verified_snapshots(
        engine, actor, proposal_id, repository, workspace_root)
    if (proposal != final_proposal or artifact != final_artifact
            or manifest(candidate) != manifest(final_candidate)):
        raise ValueError('Software review source changed while rendering')
    result['review_sha256'] = digest(result)
    return result


@dataclass(frozen=True)
class ReviewSource:
    """Operator-configured roots; HTTP callers cannot select filesystem paths."""
    repository: Path
    workspace_root: Path

    def __post_init__(self):
        object.__setattr__(self, 'repository', _directory(self.repository))
        object.__setattr__(self, 'workspace_root', _directory(self.workspace_root, private=True))


def source_from_environment(environment):
    repository = environment.get('CHOSENBBH_SOFTWARE_REVIEW_REPOSITORY')
    workspace = environment.get('CHOSENBBH_SOFTWARE_REVIEW_WORKSPACE_ROOT')
    if repository is None and workspace is None:
        return None
    if not repository or not workspace:
        raise ValueError('Both software review roots must be explicitly configured')
    return ReviewSource(Path(repository), Path(workspace))
