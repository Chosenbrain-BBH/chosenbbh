"""Trusted operator integration: exact staged bytes, one-use authority, offline execution."""
from .accounts import AccessDenied
from .improvements import digest, REQUIRED_GATES
from .software_execution import SoftwareExecution, VERSION, PROFILE
from .software_inspection import verified_snapshots, manifest
from .software_sandbox import OfflineTests, snapshot
from .software_execution_lock import attempt_lock
from .software_comparison import SoftwareComparison, comparison_binding, COMPARISON_VERSION
from .development import _path


def prepare_comparison(engine, actor, proposal_id, repository, workspace_root, *,
                       image, modules, timeout_seconds, reviewed_tests, source_selection=None):
    """Freeze the same operator-reviewed tests for both versions, without execution.

    The Git baseline is the proposal's declared baseline, not proof of the live
    production version. This review plan is not an execution-permission binding.
    """
    service = SoftwareExecution(engine)
    with engine.connect() as conn:
        service._ready(conn, actor, proposal_id)
    if (not isinstance(reviewed_tests, dict) or reviewed_tests.get('tests/__init__.py') != b''
            or any(not isinstance(name, str) or not name.startswith('tests/')
                   for name in reviewed_tests)):
        raise ValueError('Separate reviewed test files required')
    tests = dict(reviewed_tests)
    tests_sha256 = snapshot(tests, modules)
    _, artifact, baseline, candidate, _ = verified_snapshots(
        engine, actor, proposal_id, repository, workspace_root)
    baseline_files = {name:item['content'] for name,item in baseline.items()}
    candidate_files = {name:item['content'] for name,item in candidate.items()}
    # Validate ordinary reviewed runtime terms using the existing single-run
    # boundary. The comparison plan itself never becomes that permission.
    binding = {'version':VERSION, 'profile':PROFILE, 'artifact_sha256':digest(artifact),
        'candidate_snapshot_sha256':artifact['workspace_manifest_sha256'],
        'image':image, 'modules':list(modules), 'timeout_seconds':timeout_seconds}
    with engine.connect() as conn:
        service._binding(conn, actor, proposal_id, binding)
    original_baseline = digest(manifest(baseline))
    original_candidate = digest(manifest(candidate))
    if source_selection is not None:
        if (type(source_selection) is not tuple or not 1<=len(source_selection)<=1000
                or len(set(source_selection))!=len(source_selection)):
            raise ValueError('Exact bounded operator source selection required')
        for name in source_selection:
            _path(name)
            if name not in candidate_files or name in {'tests','tests.py'} or name.startswith('tests/'):
                raise ValueError('Selected runtime source must exist outside reviewed tests')
    def assembled(files):
        result = {name:content for name,content in files.items()
                  if name not in {'tests','tests.py'} and not name.startswith('tests/')
                  and (source_selection is None or name in source_selection)}
        result.update(tests)
        return result
    baseline_files, candidate_files = assembled(baseline_files), assembled(candidate_files)
    plan = {'version':'software-comparison-plan-v1', 'proposal_id':proposal_id,
        'artifact_sha256':digest(artifact), 'declared_baseline_commit':artifact['baseline_commit'],
        'original_baseline_sha256':original_baseline, 'original_candidate_sha256':original_candidate,
        'reviewed_tests_sha256':tests_sha256, 'image':image, 'modules':list(modules),
        'timeout_seconds_per_version':timeout_seconds,
        'baseline_execution_snapshot_sha256':snapshot(baseline_files, modules),
        'candidate_execution_snapshot_sha256':snapshot(candidate_files, modules),
        'production_baseline_verified':False, 'execution_authorized':False,
        'release_gates_satisfied':[], 'release_gates_pending':list(REQUIRED_GATES),
        'measured_software_quality_improvement':None, 'training_truth':False,
        'production_change_authorized':False}
    return plan, baseline_files, candidate_files


def prepare(engine, actor, proposal_id, repository, workspace_root, *, image, modules, timeout_seconds):
    service = SoftwareExecution(engine)
    # Deny foreign/inactive ownership before touching private operator filesystem roots.
    with engine.connect() as conn:
        service._ready(conn, actor, proposal_id)
    _, artifact, _, candidate, _ = verified_snapshots(
        engine, actor, proposal_id, repository, workspace_root)
    files = {name:item['content'] for name,item in candidate.items()}
    binding = {'version':VERSION, 'profile':PROFILE, 'artifact_sha256':digest(artifact),
        'candidate_snapshot_sha256':snapshot(files, modules), 'image':image,
        'modules':list(modules), 'timeout_seconds':timeout_seconds}
    with engine.connect() as conn:
        service._binding(conn, actor, proposal_id, binding)
    return binding, files


def execute(engine, actor, proposal_id, approval_id, repository, workspace_root, *,
            executable, reviewed_binding):
    """Never grant consent or retry a recorded attempt. Return a durable observation ID."""
    service = SoftwareExecution(engine)
    # Freeze and validate stored reviewed terms before private filesystem access.
    with engine.connect() as conn:
        grant = service._grant(conn, actor, approval_id, reviewed_binding)
        if grant['proposal_id'] != proposal_id:
            raise AccessDenied('Offline execution proposal differs')
        binding = grant['binding']
    actual, files = prepare(engine, actor, proposal_id, repository, workspace_root,
        image=binding['image'], modules=tuple(binding['modules']), timeout_seconds=binding['timeout_seconds'])
    if actual != binding:
        raise AccessDenied('Offline execution snapshot differs from review')
    runner = OfflineTests(executable, binding['image'], timeout_seconds=binding['timeout_seconds'])
    runner.verify()
    identifier = service.begin(actor, approval_id, binding)
    checkpoint = lambda:service.check(actor, identifier, binding)
    try:
        with attempt_lock(identifier):
            result = runner.run(files, tuple(binding['modules']), checkpoint=checkpoint, resource_id=identifier)
            checkpoint()
            # Reject filesystem drift during execution; the container itself uses frozen bytes.
            after, _ = prepare(engine, actor, proposal_id, repository, workspace_root,
                image=binding['image'], modules=tuple(binding['modules']), timeout_seconds=binding['timeout_seconds'])
            if after != binding:
                raise AccessDenied('Offline execution workspace changed')
            return service.finish(actor, identifier, binding, result)
    except BaseException:
        service.stop(actor, identifier)
        raise


def execute_comparison(engine, actor, proposal_id, approval_id, repository, workspace_root, *,
                       executable, reviewed_binding, reviewed_tests, source_selection=None):
    """Run each approved version once; interruption never resumes a phase."""
    service=SoftwareComparison(engine)
    with engine.connect() as conn:
        grant=service._grant(conn,actor,approval_id,reviewed_binding)
        if grant['proposal_id']!=proposal_id:
            raise AccessDenied('Offline comparison proposal differs')
        binding=grant['binding']
    tests=dict(reviewed_tests)
    if source_selection is not None and type(source_selection) is not tuple:
        raise ValueError('Immutable operator source selection required')
    def prepared():
        plan,baseline,candidate=prepare_comparison(engine,actor,proposal_id,repository,workspace_root,
            image=binding['image'],modules=tuple(binding['modules']),
            timeout_seconds=binding['timeout_seconds'],reviewed_tests=tests,source_selection=source_selection)
        if comparison_binding(plan)!=binding:
            raise AccessDenied('Offline comparison snapshot differs from review')
        return {'baseline':baseline,'candidate':candidate}
    prepared()
    runner=OfflineTests(executable,binding['image'],timeout_seconds=binding['timeout_seconds'])
    runner.verify()
    identifier=service.begin(actor,approval_id,binding)
    checkpoint=lambda:service.check(actor,identifier,binding)
    try:
        with attempt_lock(identifier):
            results={}
            for phase in ('baseline','candidate'):
                checkpoint()
                files=prepared()[phase]
                results[phase]=runner.run(files,tuple(binding['modules']),checkpoint=checkpoint,
                    resource_id=identifier)
                checkpoint()
            prepared()
            return service.finish(actor,identifier,binding,{
                'version':'software-offline-comparison-v1',**results,'process_outputs_trusted':False,
                'production_baseline_verified':False,'measured_software_quality_improvement':None,
                'release_gates_satisfied':[],'production_change_authorized':False})
    except BaseException:
        service.stop(actor,identifier)
        raise


def recover(engine, actor, identifier, *, executable):
    """Explicit recovery of one owned attempt; never scan/prune unrelated resources."""
    service = SoftwareExecution(engine)
    grant = service.cleanup_target(actor, identifier)
    if grant['binding'].get('version') not in {VERSION,COMPARISON_VERSION}:
        raise ValueError('This recovery path cannot adopt another execution profile')
    runner = OfflineTests(executable, grant['binding']['image'],
        timeout_seconds=grant['binding']['timeout_seconds'])
    with attempt_lock(identifier):
        service.cleanup_target(actor, identifier, interrupt=True)
        result = runner.recover(identifier)
        service.confirm_cleanup(actor, identifier)
        return result
