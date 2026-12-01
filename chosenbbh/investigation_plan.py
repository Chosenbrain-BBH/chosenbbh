"""Route static context review from local history without granting execution."""
import re
from .source_parameters import review as parameter_review, LIMIT_REASONS
from .research_requirements import review_questions

VERSION = 'static-context-review-plan-v5'


def plan(finding):
    memory = finding.get('research_memory')
    identifiers = []
    disposition = 'validation_context_review'
    action = 'Review context and identify a permitted safe validation method'
    if memory is not None:
        if not isinstance(memory, dict):
            disposition = 'history_integrity_review'
        else:
            candidates = memory.get('structural_candidates', {})
            if (not isinstance(candidates, dict)
                    or type(candidates.get('truncated', False)) is not bool
                    or candidates.get('truncated') is True
                    or type(candidates.get('integrity_exclusions', 0)) is not int
                    or candidates.get('integrity_exclusions', 0) != 0):
                disposition = 'history_integrity_review'
            else:
                matches = candidates.get('matches', [])
                if not isinstance(matches, list) or len(matches) > 10:
                    disposition = 'history_integrity_review'
                else:
                    for match in matches:
                        if (not isinstance(match, dict) or not isinstance(match.get('finding_id'), str)
                                or not re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', match['finding_id'])
                                or match.get('statement_sha256') != finding.get('root_cause_sha256')
                                or match.get('rule_id') != finding.get('rule_id')
                                or match.get('verified_duplicate') is not False
                                or match.get('training_truth') is not False):
                            disposition = 'history_integrity_review'
                            identifiers = []
                            break
                        identifiers.append(match['finding_id'])
                    if identifiers and disposition != 'history_integrity_review':
                        disposition = 'prior_context_review'
    if disposition == 'prior_context_review':
        action = 'Compare the earlier finding context before proposing additional validation'
    elif disposition == 'history_integrity_review':
        action = 'Review incomplete or inconsistent finding history before proposing additional validation'
    parameter_context = parameter_review(finding.get('source_parameter_dependencies'), finding.get('source_sha256'),
        finding.get('root_cause_sha256'), finding.get('line'))
    if disposition == 'validation_context_review':
        if parameter_context['status'] == 'captured':
            unresolved = parameter_context['unresolved_argument_reference_count'] > 0
            if parameter_context['path_count'] > 0:
                disposition = 'parameter_context_review'
                action = ('Review parameter trust and unresolved argument origins before proposing safe validation'
                    if unresolved else 'Review parameter trust and local reference paths before proposing safe validation')
            elif unresolved:
                disposition = 'argument_origin_review'
                action = 'Review unresolved argument origins before proposing safe validation'
        elif parameter_context['omission_reason'] in LIMIT_REASONS:
            disposition = 'analysis_limit_review'
            action = 'Review omitted parameter context and its analysis limits before proposing safe validation'
    questions = review_questions(finding.get('rule_id'))
    advisory_questions = []
    advisory = memory.get('advisory_history') if isinstance(memory, dict) else None
    if advisory is not None:
        valid = (isinstance(advisory, dict) and advisory.get('version') == 'advisory-history-v1'
            and advisory.get('training_truth') is False
            and advisory.get('automatic_execution_authorized') is False
            and type(advisory.get('truncated')) is bool
            and type(advisory.get('integrity_exclusions')) is int
            and advisory['integrity_exclusions'] == 0
            and isinstance(advisory.get('matches'), list) and len(advisory['matches']) <= 3)
        if valid:
            for match in advisory['matches']:
                gaps = match.get('missing_evidence') if isinstance(match, dict) else None
                if (not isinstance(match, dict) or match.get('training_truth') is not False
                        or match.get('automatic_execution_authorized') is not False
                        or match.get('verification_status') != 'unverified_model_hypothesis'
                        or type(match.get('same_source_snapshot')) is not bool
                        or not isinstance(match.get('analysis_id'), str)
                        or re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', match['analysis_id']) is None
                        or not isinstance(match.get('request_sha256'), str)
                        or re.fullmatch(r'[0-9a-f]{64}', match['request_sha256']) is None
                        or not isinstance(gaps, list) or not 1 <= len(gaps) <= 10
                        or any(not isinstance(gap, str) or not 1 <= len(gap) <= 500 for gap in gaps)):
                    valid = False
                    break
                if match['same_source_snapshot']:
                    advisory_questions.extend({'analysis_id': match['analysis_id'],
                        'request_sha256': match['request_sha256'], 'question': gap,
                        'status': 'unverified', 'basis': 'prior_model_proposal'} for gap in gaps)
        if not valid:
            advisory_questions = []
            disposition = 'history_integrity_review'
            action = 'Review incomplete or inconsistent finding history before proposing additional validation'
        elif advisory_questions and disposition != 'history_integrity_review':
            disposition = 'prior_advisory_review'
            action = 'Review unresolved evidence gaps from prior AI advice alongside the required evidence checklist'
    assessment_questions = []
    assessment_history = memory.get('assessment_history') if isinstance(memory, dict) else None
    if assessment_history is not None:
        assessments = memory.get('recent_assessments')
        valid = (isinstance(assessment_history, dict)
            and assessment_history.get('version') == 'evidence-linked-assessment-history-v1'
            and assessment_history.get('truncated') is False
            and type(assessment_history.get('integrity_exclusions')) is int
            and assessment_history['integrity_exclusions'] == 0
            and assessment_history.get('limit') == 5
            and isinstance(assessments, list) and len(assessments) <= 5)
        prompts = {
            'false_positive': 'Recheck the source context behind the prior false-positive assessment before proposing validation.',
            'insufficient_evidence': 'Identify the missing evidence in the prior assessment and whether the current snapshot resolves it.',
            'needs_validation': 'Review the prior validation request and identify an independently permitted method.',
            'known_duplicate': 'Compare the referenced earlier finding before deciding whether this observation repeats its context.'}
        if valid:
            seen = set()
            for assessment in assessments:
                if (not isinstance(assessment, dict) or type(assessment.get('decision')) is not str
                        or assessment['decision'] not in prompts
                        or assessment.get('evidence_link_verified') is not True
                        or assessment.get('training_truth') is not False
                        or assessment.get('verification_status') != 'reviewer_assessment'
                        or (assessment['decision'] == 'known_duplicate') != bool(assessment.get('duplicate_finding_id'))
                        or assessment.get('duplicate_finding_id') is not None and (not isinstance(assessment['duplicate_finding_id'], str)
                            or re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', assessment['duplicate_finding_id']) is None)
                        or any(not isinstance(assessment.get(key), str) or re.fullmatch(
                            r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', assessment[key]) is None
                            for key in ('review_id', 'observation_id'))):
                    valid = False
                    break
                if assessment['decision'] not in seen:
                    seen.add(assessment['decision'])
                    assessment_questions.append({'review_id': assessment['review_id'],
                        'observation_id': assessment['observation_id'], 'decision': assessment['decision'],
                        'duplicate_finding_id': assessment.get('duplicate_finding_id'),
                        'question': prompts[assessment['decision']], 'basis': 'prior_human_assessment',
                        'finding_validity_verified': False, 'automatic_execution_authorized': False})
        if not valid:
            assessment_questions = []
            disposition = 'history_integrity_review'
            action = 'Review incomplete or inconsistent finding history before proposing additional validation'
        elif assessment_questions and disposition != 'history_integrity_review':
            disposition = 'prior_assessment_review'
            action = 'Review the evidence-linked prior assessments alongside the current source context and required evidence checklist'
    return {'version': VERSION, 'evidence_review': {'version': 'static-evidence-questions-v1',
        'questions': questions, 'evidence_verified': False, 'automatic_execution_authorized': False}, 'disposition': disposition, 'required_action': action,
        'prior_advisory_questions': advisory_questions,
        'prior_assessment_questions': assessment_questions,
        'advisory_history_truncated': isinstance(advisory, dict) and advisory.get('truncated') is True,
        'parameter_reference_context': parameter_context,
        'candidate_finding_ids': sorted(set(identifiers)),
        'basis': 'local_history_and_evidence_linked_human_assessments' if assessment_questions
            else 'local_history_and_unverified_model_proposals' if advisory_questions
            else 'local_structural_history_not_verified_root_cause',
        'validation_performed': False, 'verified_duplicate': False,
        'report_eligible': False, 'training_truth': False,
        'automatic_execution_authorized': False}
