"""Single-use paired offline consent and bounded untrusted observations."""
import json
import re
from .software_execution import SoftwareExecution, VERSION, PROFILE, validate_observation
from .improvements import digest, REQUIRED_GATES

COMPARISON_VERSION = 'software-comparison-permission-v1'
PLAN_KEYS = {'version','proposal_id','artifact_sha256','declared_baseline_commit',
    'original_baseline_sha256','original_candidate_sha256','reviewed_tests_sha256','image','modules',
    'timeout_seconds_per_version','baseline_execution_snapshot_sha256','candidate_execution_snapshot_sha256',
    'production_baseline_verified','execution_authorized','release_gates_satisfied','release_gates_pending',
    'measured_software_quality_improvement','training_truth','production_change_authorized'}


def comparison_binding(plan):
    if (not isinstance(plan, dict) or set(plan)!=PLAN_KEYS
            or plan['version']!='software-comparison-plan-v1'
            or plan['production_baseline_verified'] is not False or plan['execution_authorized'] is not False
            or plan['release_gates_satisfied']!=[] or plan['release_gates_pending']!=REQUIRED_GATES
            or plan['measured_software_quality_improvement'] is not None
            or plan['training_truth'] is not False or plan['production_change_authorized'] is not False):
        raise ValueError('Exact unapproved comparison plan required')
    plan=json.loads(json.dumps(plan,allow_nan=False))
    return {'version':COMPARISON_VERSION,'profile':PROFILE,'artifact_sha256':plan['artifact_sha256'],
        'original_candidate_sha256':plan['original_candidate_sha256'],
        'comparison_plan_sha256':digest(plan),'reviewed_tests_sha256':plan['reviewed_tests_sha256'],
        'baseline_snapshot_sha256':plan['baseline_execution_snapshot_sha256'],
        'candidate_snapshot_sha256':plan['candidate_execution_snapshot_sha256'],
        'image':plan['image'],'modules':plan['modules'],'timeout_seconds':plan['timeout_seconds_per_version'],
        'total_test_timeout_seconds':2*plan['timeout_seconds_per_version']}


class SoftwareComparison(SoftwareExecution):
    observation_type = 'software_offline_comparison_observation'
    observation_version = COMPARISON_VERSION

    def _binding(self, conn, actor, proposal_id, binding, *, lock=False):
        keys={'version','profile','artifact_sha256','original_candidate_sha256','comparison_plan_sha256',
            'reviewed_tests_sha256','baseline_snapshot_sha256','candidate_snapshot_sha256',
            'image','modules','timeout_seconds','total_test_timeout_seconds'}
        if (not isinstance(binding,dict) or set(binding)!=keys or binding['version']!=COMPARISON_VERSION
                or type(binding['timeout_seconds']) is not int
                or type(binding['total_test_timeout_seconds']) is not int
                or binding['total_test_timeout_seconds']!=2*binding['timeout_seconds']
                or any(not isinstance(binding[key],str) or not re.fullmatch(r'[0-9a-f]{64}',binding[key])
                    for key in ('original_candidate_sha256','comparison_plan_sha256','reviewed_tests_sha256',
                                'baseline_snapshot_sha256','candidate_snapshot_sha256'))):
            raise ValueError('Exact paired offline execution binding required')
        original={'version':VERSION,'profile':binding['profile'],'artifact_sha256':binding['artifact_sha256'],
            'candidate_snapshot_sha256':binding['original_candidate_sha256'],'image':binding['image'],
            'modules':binding['modules'],'timeout_seconds':binding['timeout_seconds']}
        return super()._binding(conn,actor,proposal_id,original,lock=lock)

    def _validate_result(self, binding, result):
        keys={'version','baseline','candidate','process_outputs_trusted','production_baseline_verified',
            'measured_software_quality_improvement','release_gates_satisfied','production_change_authorized'}
        if (not isinstance(result,dict) or set(result)!=keys
                or result['version']!='software-offline-comparison-v1'
                or result['process_outputs_trusted'] is not False
                or result['production_baseline_verified'] is not False
                or result['measured_software_quality_improvement'] is not None
                or result['release_gates_satisfied']!=[] or result['production_change_authorized'] is not False):
            raise ValueError('Paired process observations cannot approve release gates')
        for phase in ('baseline','candidate'):
            expected=dict(binding,candidate_snapshot_sha256=binding[phase+'_snapshot_sha256'])
            validate_observation(expected,result[phase])
