"""Read completed, source-bound advisory history without promoting it to truth."""
import json
import re
from sqlalchemy import select
from .database import records, research_jobs
from .persistence import finding_fingerprint
from .source_provenance import KIND as RETAINED_SOURCE,completed_source,passive_history,retained_sources


def related(conn, result, finding):
    # Imports remain local: model analysis also uses the existing queue/persistence.
    from .observation_analysis import digest, build_request
    from .reasoning import parse_advice
    if result.get('asset_kind')==RETAINED_SOURCE:
        asset=result.get('asset_id')
        retained=(retained_sources(conn,result['owner_id'],asset_id=asset,limit=7)
            if type(asset) is str and re.fullmatch('[0-9a-f]{64}',asset) else [])
        retained=[row for row in retained if row['program_id']==result['program_id']]
        # Only the separate retained-source lane may supply current paid
        # hypotheses. Legacy repository rows confer no authority here.
        from .source_model_advice import related as retained_advice
        matches=retained_advice(conn,result,finding,identifiers=[row['id'] for row in retained])
        return {'version':'advisory-history-v1','matches':matches,
            'truncated':len(retained)>6,'integrity_exclusions':0,
            'training_truth':False,'automatic_execution_authorized':False,
            'retained_source_history':passive_history(retained)}
    target = finding_fingerprint(result, finding)
    rows = list(conn.execute(select(records).join(research_jobs,
        research_jobs.c.result_record_id == records.c.id).where(
        records.c.owner_id == result['owner_id'], research_jobs.c.owner_id == result['owner_id'],
        records.c.program_id == result['program_id'], records.c.kind == 'model_analysis',
        research_jobs.c.state == 'succeeded').order_by(records.c.created_at.desc(), records.c.id)
        .limit(7)).mappings())
    matches = []
    exclusions = 0
    for row in rows[:6]:
        payload = row['payload']
        source_row=completed_source(conn,result['owner_id'],payload.get('source_id'),
            program_id=result['program_id'],allow_retained=False)
        if (source_row is None or not isinstance(source_row['payload'],dict)
                or source_row['payload'].get('asset_kind')==RETAINED_SOURCE
                or digest(source_row['payload']) != payload.get('source_sha256')):
            exclusions += 1
            continue
        source = source_row['payload']
        if source.get('asset_id') != result['asset_id']:
            continue
        indexes, assessments = payload.get('indexes'), payload.get('assessments')
        if (not isinstance(indexes, list)
                or not isinstance(assessments, list) or len(indexes) != len(assessments)
                or not 1 <= len(indexes) <= 20):
            exclusions += 1
            continue
        for index, assessment in zip(indexes, assessments):
            try:
                if type(index) is not int or not 0 <= index < len(source['findings']):
                    raise ValueError('Invalid observation index')
                prior = source['findings'][index]
                if finding_fingerprint(source, prior) != target:
                    continue
                request, evidence, binding = build_request(source, prior)
                if (assessment.get('request_sha256') != request.request_sha256
                        or assessment.get('binding_sha256') != binding
                        or assessment.get('interpretation_status') != 'unverified_model_hypothesis'
                        or any(assessment.get(flag) is not False for flag in
                            ('validation_performed', 'report_eligible', 'automatic_execution_authorized', 'training_truth'))):
                    raise ValueError('Invalid advisory binding')
                advice = parse_advice(json.dumps(assessment['advice']), evidence)
                if len(matches) < 3:
                    matches.append({'analysis_id': row['id'], 'source_id': source_row['id'],
                        'request_sha256': request.request_sha256,
                        'same_source_snapshot': prior['source_sha256'] == finding['source_sha256'],
                        'disposition': advice['disposition'], 'missing_evidence': advice['missing_evidence'],
                        'verification_status': 'unverified_model_hypothesis', 'training_truth': False,
                        'automatic_execution_authorized': False})
            except (ValueError, TypeError, KeyError, AttributeError, IndexError):
                exclusions += 1
    return {'version': 'advisory-history-v1', 'matches': matches,
        'truncated': len(rows) > 6, 'integrity_exclusions': exclusions,
        'training_truth': False, 'automatic_execution_authorized': False}
