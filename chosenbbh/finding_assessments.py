"""Bounded, owner-only source observations with source-bound advisory results."""
import json
import re
from pathlib import PurePosixPath
from sqlalchemy import select, func, or_
from .database import records, research_jobs, finding_observations
from .observation_analysis import digest, build_request
from .reasoning import parse_advice
from .persistence import finding_fingerprint
from .investigation_plan import plan
from .source_provenance import (KIND as RETAINED_SOURCE, completed_source,
    legacy_source_condition, passive_history, retained_sources)

MAX_ASSESSMENT_SOURCES = 20


def source_file_context(source, finding):
    """Describe a bound filename, never infer execution, impact or eligibility.

    This is a read-only projection: source bytes, stored observations and model
    request hashes are unchanged. Older or inconsistent inventories stay unknown.
    """
    unavailable = {'version': 'source-file-context-v1', 'kind': 'unknown',
        'basis': 'source_file_binding_unavailable', 'validation_performed': False,
        'production_execution_verified': False, 'report_eligibility_verified': False}
    if not isinstance(source, dict) or not isinstance(finding, dict):
        return unavailable
    component, sha = finding.get('component'), finding.get('source_sha256')
    manifest, files = source.get('source_manifest'), source.get('files')
    if (source.get('source_language') != 'go'
            or finding.get('rule_id') not in ('GO-EXEC-CONTROL', 'GO-TLS-VERIFY')
            or not isinstance(component, str)
            or re.fullmatch(r'[A-Za-z0-9_.\-/]{1,500}', component) is None
            or not component.endswith('.go')
            or str(PurePosixPath(component)) != component
            or PurePosixPath(component).is_absolute()
            or any(part in ('.', '..', '.git') for part in PurePosixPath(component).parts)
            or not isinstance(sha, str) or re.fullmatch(r'[0-9a-f]{64}', sha) is None
            or not isinstance(manifest, dict) or manifest.get(component) != sha
            or not isinstance(files, list) or not 1 <= len(files) <= 200):
        return unavailable
    matches = [row for row in files if isinstance(row, dict) and row.get('path') == component]
    test_file = component.endswith('_test.go')
    if (len(matches) != 1 or matches[0].get('source_sha256') != sha
            or matches[0].get('test_file_name') is not test_file):
        return unavailable
    return dict(unavailable, kind='go_test_file' if test_file else 'other_go_file',
        basis='manifest_bound_go_filename', component=component, source_sha256=sha)


def scanner_presence(source, finding, latest, *, source_id, latest_id):
    """Compare retained scanner occurrences; absence is never remediation."""
    value = {'version': 'source-scanner-presence-v1', 'status': 'comparison_unavailable',
        'source_record_id': source_id, 'latest_scan_record_id': latest_id,
        'vulnerability_resolution_verified': False, 'validation_performed': False,
        'training_truth': False}
    try:
        from .source_changes import compare
        from .finding_changes import _observations
        if source.get('source_language') == 'go':
            from .go_observation_history import comparable
            old, new = comparable(source, latest)
        else:
            if source.get('tool') != 'bandit' or compare(latest, dict(source, record_id=source_id))['status'] != 'compared':
                return value
            old, new = _observations(source), _observations(latest)
        key = (finding['component'], finding['rule_id'], finding['root_cause_sha256'])
        if (source['source_manifest'].get(finding['component']) != finding['source_sha256']
                or not old.get(key)):
            return value
        present = bool(new.get(key))
        return dict(value, status='observed_in_latest_available_scan' if present
            else 'not_observed_in_latest_available_scan')
    except (ValueError, TypeError, KeyError, AttributeError):
        return value


def review_preparation(source, finding):
    """Project the existing trusted planner, never stored claims of validation."""
    unavailable = {'version': 'source-evidence-review-v1', 'status': 'unavailable',
        'reason': 'source_evidence_binding_unavailable', 'questions': [],
        'validation_performed': False, 'report_eligible': False,
        'automatic_execution_authorized': False}
    try:
        sha = finding.get('source_sha256')
        validation = finding.get('validation')
        language = source.get('source_language', 'python')
        rule = finding.get('rule_id')
        if (not isinstance(sha, str) or re.fullmatch(r'[0-9a-f]{64}', sha) is None
                or not isinstance(source.get('source_manifest'), dict)
                or source['source_manifest'].get(finding.get('component')) != sha
                or finding.get('status') != 'suspected' or not isinstance(validation, dict)
                or validation.get('validation_performed') is not False
                or validation.get('vulnerability_status') != 'insufficient_evidence'
                or not isinstance(rule, str)
                or not ((language == 'python' and re.fullmatch(r'B[0-9]{3}', rule))
                    or (language == 'go' and rule in {'GO-EXEC-CONTROL', 'GO-TLS-VERIFY'}))):
            return unavailable
        prepared = plan(finding)
        return {'version': 'source-evidence-review-v1', 'status': 'prepared',
            'source_sha256': sha, 'plan_profile': prepared['version'],
            'disposition': prepared['disposition'], 'required_action': prepared['required_action'],
            'questions': prepared['evidence_review']['questions'],
            'validation_performed': False, 'report_eligible': False,
            'automatic_execution_authorized': False}
    except (ValueError, TypeError, KeyError, AttributeError):
        return unavailable


def summary(engine, actor):
    if actor['role'] == 'reviewer':
        return {'version': 1, 'observations': [], 'truncated': False}
    with engine.connect() as conn:
        observed_at = select(func.max(finding_observations.c.observed_at)).where(
            finding_observations.c.investigation_id == records.c.id).scalar_subquery()
        sources = list(conn.execute(select(records,observed_at.label('_observed_at')).join(research_jobs,
            research_jobs.c.result_record_id == records.c.id).where(
            records.c.owner_id == actor['id'], research_jobs.c.owner_id == actor['id'],
            records.c.kind == 'investigation', research_jobs.c.state == 'succeeded',
            legacy_source_condition(),
            or_(records.c.payload['scan_outcome'].as_string().is_(None),
                records.c.payload['scan_outcome'].as_string() != 'unchanged'))
            .order_by(records.c.created_at.desc(), observed_at.desc().nulls_last(), records.c.id.desc()).limit(6)).mappings())
        sources.extend(retained_sources(conn,actor['id']))
        sources=sorted(sources,key=lambda row:(row['created_at'],row['_observed_at'] or '',row['id']),reverse=True)[:6]
        analyses = list(conn.execute(select(records).join(research_jobs,
            research_jobs.c.result_record_id == records.c.id).where(
            records.c.owner_id == actor['id'], research_jobs.c.owner_id == actor['id'],
            records.c.kind == 'model_analysis', research_jobs.c.state == 'succeeded')
            .order_by(records.c.created_at.desc(), records.c.id).limit(100)).mappings())
        # Display remains the five recent investigations. Resolve older original
        # sources only for retained model records, with independent tenant/job
        # filters and a fixed source-read ceiling. Never rescan or redispatch.
        source_ids = []
        sources_truncated = False
        for model in analyses:
            payload = model['payload']
            identifier = payload.get('source_id') if isinstance(payload, dict) else None
            if (not isinstance(identifier, str) or re.fullmatch(
                    r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', identifier) is None
                    or identifier in source_ids):
                continue
            if len(source_ids) == MAX_ASSESSMENT_SOURCES:
                sources_truncated = True
                continue
            source_ids.append(identifier)
        assessment_sources={}
        for identifier in source_ids:
            row=completed_source(conn,actor['id'],identifier,strict_legacy_identity=True,allow_retained=False)
            # The legacy repository model queue has no retained-source authority. A
            # forged legacy model row cannot manufacture advice for this family.
            if row is not None and isinstance(row['payload'],dict) and row['payload'].get('asset_kind')!=RETAINED_SOURCE:
                assessment_sources[identifier]=row
        from .source_model_advice import current
        retained_advice={}
        for advice in current(conn,actor,identifiers=[row['id'] for row in sources if '_retained_source' in row]):
            retained_advice.setdefault((advice['source_record_id'],advice['observation_index']),advice)
    output = []
    advice_pool = {}
    seen = set()
    truncated = len(sources) > 5 or len(analyses) == 100 or sources_truncated
    # Newest completed matching advice wins across original source records.
    for model in analyses:
        payload = model['payload']
        if not isinstance(payload, dict):
            continue
        row = assessment_sources.get(payload.get('source_id')) if isinstance(payload.get('source_id'), str) else None
        if row is None or model['program_id'] != row['program_id']:
            continue
        source = row['payload']
        if (not isinstance(source, dict) or source.get('owner_id') != actor['id']
                or source.get('program_id') != row['program_id']):
            continue
        findings = source.get('findings', [])
        indexes, assessments = payload.get('indexes'), payload.get('assessments')
        if (not isinstance(findings, list) or len(findings) > 1000
                or payload.get('source_sha256') != digest(source)
                or not isinstance(indexes, list) or not isinstance(assessments, list)
                or not 1 <= len(indexes) <= 20 or len(indexes) != len(assessments)
                or any(type(index) is not int for index in indexes)
                or len(set(indexes)) != len(indexes)):
            continue
        for index, assessment in zip(indexes, assessments):
            if not 0 <= index < len(findings):
                continue
            try:
                request, evidence, binding = build_request(source, findings[index])
                if (assessment.get('request_sha256') != request.request_sha256
                        or assessment.get('binding_sha256') != binding
                        or assessment.get('interpretation_status') != 'unverified_model_hypothesis'
                        or any(assessment.get(flag) is not False for flag in
                            ('validation_performed', 'report_eligible', 'automatic_execution_authorized', 'training_truth'))):
                    continue
                advice = parse_advice(json.dumps(assessment['advice']), evidence)
                matched = {'record_id': model['id'], 'source_record_id': row['id'], 'advice': advice}
                advice_pool.setdefault((row['program_id'], request.request_sha256, binding), matched)
            except (ValueError, TypeError, KeyError, AttributeError):
                continue
    # Keep the latest observation for each durable finding identity. An earlier
    # assessment is reusable only when the complete canonical request matches.
    for row in sources[:5]:
        source = row['payload']
        findings = source.get('findings', [])
        if not isinstance(findings, list):
            continue
        for index, finding in enumerate(findings):
            if not isinstance(finding, dict):
                continue
            try:
                identity = finding_fingerprint(source, finding)
            except (ValueError, TypeError, KeyError):
                continue
            if identity in seen:
                continue
            if len(output) == 50:
                truncated = True
                break
            seen.add(identity)
            assessment = None
            try:
                request, _, binding = build_request(source, finding)
                if source.get('asset_kind')==RETAINED_SOURCE:
                    advice=retained_advice.get((row['id'],index))
                    if (advice and advice['program_id']==row['program_id'] and advice['source_sha256']==digest(source)
                            and advice['request_sha256']==request.request_sha256 and advice['binding_sha256']==binding):
                        assessment={'record_id':advice['analysis_id'],'source_record_id':row['id'],
                            'advice':advice['advice'],'interpretation_status':'unverified_model_hypothesis',
                            'validation_performed':False,'report_eligible':False,'training_truth':False,
                            'automatic_execution_authorized':False,'cost_verification':advice['cost_verification']}
                else:
                    assessment = advice_pool.get((row['program_id'], request.request_sha256, binding))
            except (ValueError, TypeError, KeyError):
                pass
            item = {'source_record_id': row['id'], 'index': index,
                'program_id': row['program_id'], 'validation_performed': False,
                'status': 'suspected', 'assessment': assessment,
                'source_file_context': source_file_context(source, finding),
                'review_preparation': review_preparation(source, finding)}
            if '_retained_source' in row:
                same_origin=[candidate for candidate in sources if '_retained_source' in candidate
                    and candidate['program_id']==row['program_id']
                    and candidate['payload'].get('asset_id')==source.get('asset_id')]
                item['retained_source_history']=passive_history(same_origin)
            candidates = [candidate for candidate in sources
                if candidate['program_id'] == row['program_id']
                and isinstance(candidate['payload'], dict)
                and candidate['payload'].get('asset_id') == source.get('asset_id')]
            latest = candidates[0] if candidates else row
            item['scanner_presence'] = scanner_presence(source, finding, latest['payload'],
                source_id=row['id'], latest_id=latest['id'])
            if sum(candidate['created_at'] == latest['created_at'] for candidate in candidates) > 1:
                item['scanner_presence'].update(status='comparison_unavailable',
                    latest_scan_record_id=None, reason='publication_order_ambiguous')
            for key in ('component', 'rule_id', 'observation', 'source_statement_redacted'):
                value = finding.get(key)
                item[key] = value[:4000] if isinstance(value, str) else None
            line = finding.get('line')
            item['line'] = line if type(line) is int and line > 0 else None
            output.append(item)
    return {'version': 1, 'observations': output, 'truncated': truncated}
