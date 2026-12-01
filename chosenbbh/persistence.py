"""Shared, tenant-scoped investigation/evidence/report persistence."""
import hashlib
import json
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from sqlalchemy import select, insert, update
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.dialects.postgresql import insert as postgres_insert

from .accounts import audit
from .database import records, finding_identities, finding_observations, report_identities
from .investigation_plan import plan


def conflict_insert(conn, table):
    return (postgres_insert if conn.dialect.name == "postgresql" else sqlite_insert)(table)


@contextmanager
def approval_transaction(engine, connection=None):
    """Join a trusted caller's transaction without independently committing it."""
    if connection is None:
        with engine.begin() as conn:
            yield conn
    else:
        from sqlalchemy.engine import Connection
        if (not isinstance(connection, Connection) or connection.engine is not engine
                or connection.closed or not connection.in_transaction()):
            raise ValueError('Active transaction from the same engine required')
        yield connection


def finding_fingerprint(result, finding):
    fields = [result["owner_id"], result["program_id"], result["asset_id"],
              finding["component"], finding["rule_id"], finding["root_cause_sha256"]]
    return hashlib.sha256(json.dumps(fields, ensure_ascii=True).encode()).hexdigest()


def save_investigation(conn, identifier, result):
    now = int(time.time())
    owner, program = result["owner_id"], result["program_id"]
    if not owner or not program or not result.get("policy_reference"):
        raise ValueError("Investigation lacks ownership/authorization provenance")
    conn.execute(insert(records).values(id=identifier, owner_id=owner, program_id=program,
                                       kind="investigation", payload=result, created_at=now))
    # Most repeated findings share one first snapshot. Retain only one baseline
    # so refreshes avoid repeated large JSON reads without growing a history cache.
    cached_first_id, cached_first = None, None
    for finding in result.get("findings", []):
        if finding.get("status") != "suspected":
            raise ValueError("Scanner output cannot claim validation")
        for digest in [finding["source_sha256"], finding["root_cause_sha256"]]:
            if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                raise ValueError("Finding provenance needs SHA-256 digests")
        if result.get("source_manifest", {}).get(finding["component"]) != finding["source_sha256"]:
            raise ValueError("Finding evidence differs from the authorized source manifest")
        fingerprint = finding_fingerprint(result, finding)
        record_id = str(uuid.uuid5(uuid.NAMESPACE_URL, "chosenbbh-finding:" + fingerprint))
        payload = dict(finding, fingerprint=fingerprint, asset_id=result["asset_id"],
                       asset_kind=result["asset_kind"], first_investigation_id=identifier,
                       latest_investigation_id=identifier)
        created = conn.execute(conflict_insert(conn, records).values(id=record_id, owner_id=owner,
            program_id=program, kind="finding", payload=payload, created_at=now)
            .on_conflict_do_nothing(index_elements=[records.c.id]).returning(records.c.id)).scalar_one_or_none()
        if created is None:
            existing = conn.execute(select(records).where(records.c.id == record_id)
                .with_for_update()).mappings().one()
            old = existing['payload']
            if (existing['owner_id'] != owner or existing['program_id'] != program
                    or existing['kind'] != 'finding' or not isinstance(old, dict)
                    or old.get('fingerprint') != fingerprint or old.get('asset_id') != result['asset_id']
                    or not isinstance(old.get('first_investigation_id'), str)):
                raise ValueError('Static finding exceeds its original research boundary')
            if cached_first_id != old['first_investigation_id']:
                cached_first = conn.execute(select(records).where(
                    records.c.id == old['first_investigation_id'], records.c.owner_id == owner,
                    records.c.program_id == program, records.c.kind == 'investigation')).mappings().first()
                cached_first_id = old['first_investigation_id']
            first = cached_first
            original = first['payload'] if first is not None else None
            original_findings = original.get('findings') if isinstance(original, dict) else None
            retained_baseline=False
            if first is not None and result.get('asset_kind')=='retained_source_snapshot':
                from .source_evidence_retention import original_matches
                retained_baseline=original_matches(conn,first,result,finding)
            if not retained_baseline and (not isinstance(original_findings, list) or len(original_findings) > 1000
                    or any(original.get(field) != result[field] for field in
                        ('owner_id', 'program_id', 'asset_id', 'asset_kind'))
                    or not isinstance(original.get('source_manifest'), dict)
                    or not any(isinstance(item, dict) and all(item.get(field) == finding[field]
                            for field in ('component', 'rule_id', 'root_cause_sha256'))
                        and isinstance(item.get('source_sha256'), str)
                        and original['source_manifest'].get(item['component']) == item['source_sha256']
                        for item in original_findings)):
                raise ValueError('Static finding lacks its original investigation')
            payload['first_investigation_id'] = first['id']
            # The stable identity points at the latest published observation.
            # Evidence and exact-observation reviews remain immutable history.
            conn.execute(update(records).where(records.c.id == record_id).values(payload=payload))
        conn.execute(conflict_insert(conn, finding_identities).values(fingerprint=fingerprint,
            record_id=record_id, last_seen_at=now).on_conflict_do_nothing(index_elements=[finding_identities.c.fingerprint]))
        conn.execute(update(finding_identities).where(finding_identities.c.fingerprint == fingerprint).values(last_seen_at=now))
        validation = finding.get("validation")
        if validation:
            if validation.get("validation_performed") is not False or validation.get("vulnerability_status") != "insufficient_evidence":
                raise ValueError("Static gate cannot claim runtime validation")
            action_id = str(uuid.uuid5(uuid.NAMESPACE_URL, "chosenbbh-validation-action:" + fingerprint))
            review_plan = plan(finding)
            prior_action = conn.execute(select(records).where(records.c.id == action_id)).mappings().first()
            if prior_action is not None and (prior_action['owner_id'] != owner
                    or prior_action['program_id'] != program or prior_action['kind'] != 'action'):
                raise ValueError('Review task exceeds its research boundary')
            action = {"title": (f"Review {finding['rule_id']} at {finding['component']}:{finding['line']}")[:300],
                      "action_type": "validation_review", "status": "open", "finding_id": record_id,
                      "validation": validation, "first_investigation_id": identifier if prior_action is None
                          else prior_action['payload']['first_investigation_id'],
                      "latest_investigation_id": identifier, "research_plan": review_plan,
                      "required_action": review_plan['required_action'],
                      "how_to_proceed": "Review these unresolved evidence questions: " + " ".join(
                          row['question'] for row in review_plan['evidence_review']['questions']) +
                          (" Review the prior assessment context: " + " ".join(
                              row['question'] for row in review_plan['prior_assessment_questions'])
                              if review_plan['prior_assessment_questions'] else "") +
                          " Record a context assessment; these questions do not authorize testing.",
                      "paid_service_required": False, "automatic_execution_authorized": False}
            action_created = conn.execute(conflict_insert(conn, records).values(id=action_id, owner_id=owner,
                program_id=program, kind="action", payload=action, created_at=now)
                .on_conflict_do_nothing(index_elements=[records.c.id]).returning(records.c.id)).scalar_one_or_none()
            if action_created:
                audit(conn, owner, "validation_review_required", action_id)
            else:
                conn.execute(update(records).where(records.c.id == action_id).values(payload=action))
                audit(conn, owner, 'validation_review_updated', action_id)
        conn.execute(conflict_insert(conn, finding_observations).values(id=str(uuid.uuid4()), fingerprint=fingerprint,
            investigation_id=identifier, evidence=dict(finding, tool=result["tool"],
                tool_version=result["tool_version"], policy_reference=result["policy_reference"]),
                observed_at=datetime.now(timezone.utc).isoformat())
            .on_conflict_do_nothing(index_elements=[finding_observations.c.fingerprint, finding_observations.c.investigation_id]))
    audit(conn, owner, "investigation_recorded", identifier)
    from .retrospectives import save_retrospective
    save_retrospective(conn, identifier, result)


def save_report(conn, finding):
    report = finding.report()
    fingerprint = finding.fingerprint()
    identifier = str(uuid.uuid5(uuid.NAMESPACE_URL, "chosenbbh-report:" + fingerprint))
    created = conn.execute(conflict_insert(conn, records).values(id=identifier, owner_id=finding.owner_id,
        program_id=finding.program_id, kind="report", payload=report, created_at=int(time.time()))
        .on_conflict_do_nothing(index_elements=[records.c.id]).returning(records.c.id)).scalar_one_or_none()
    conn.execute(conflict_insert(conn, report_identities).values(fingerprint=fingerprint, record_id=identifier)
        .on_conflict_do_nothing(index_elements=[report_identities.c.fingerprint]))
    if created is not None:
        audit(conn, finding.owner_id, "validated_draft_recorded", identifier)
    return created is not None


def controlled_fingerprint(result):
    """Deduplicate this exact test context, without claiming a shared code root cause."""
    fields = [result['owner_id'], result['program_id'], result['method'], result['exact_urls'],
        result['controlled_accounts'], result['expected_isolation_reference']]
    return hashlib.sha256(json.dumps(fields, ensure_ascii=True).encode()).hexdigest()


def save_controlled_observation(conn, identifier, result):
    fingerprint = controlled_fingerprint(result)
    record_id = str(uuid.uuid5(uuid.NAMESPACE_URL, 'chosenbbh-controlled-finding:' + fingerprint))
    now = int(time.time())
    existing = conn.execute(select(finding_identities.c.record_id).where(
        finding_identities.c.fingerprint == fingerprint)).scalar_one_or_none()
    if result['outcome'] != 'reproduced_cross_account_read' and existing is None:
        return None
    payload = {'category':'cross_account_read', 'method':result['method'],
        'asset':result['exact_urls'][0], 'exact_urls':result['exact_urls'],
        'controlled_accounts':result['controlled_accounts'],
        'expected_isolation_reference':result['expected_isolation_reference'],
        'status':'reproduced_pending_context_review' if result['outcome'] == 'reproduced_cross_account_read' else result['outcome'],
        'severity':'not_established', 'report_eligible':False, 'fingerprint':fingerprint,
        'root_cause_status':'implementation_not_inspected', 'first_investigation_id':identifier,
        'latest_investigation_id':identifier, 'latest_outcome':result['outcome']}
    created = conn.execute(conflict_insert(conn, records).values(id=record_id, owner_id=result['owner_id'],
        program_id=result['program_id'], kind='finding', payload=payload, created_at=now)
        .on_conflict_do_nothing(index_elements=[records.c.id]).returning(records.c.id)).scalar_one_or_none()
    if not created:
        old = conn.execute(select(records.c.payload).where(records.c.id == record_id)).scalar_one()
        payload['first_investigation_id'] = old['first_investigation_id']
        conn.execute(update(records).where(records.c.id == record_id).values(payload=payload))
    conn.execute(conflict_insert(conn, finding_identities).values(fingerprint=fingerprint,
        record_id=record_id, last_seen_at=now).on_conflict_do_update(index_elements=[finding_identities.c.fingerprint],
            set_={'last_seen_at':now}))
    conn.execute(insert(finding_observations).values(id=str(uuid.uuid4()), fingerprint=fingerprint,
        investigation_id=identifier, evidence=result, observed_at=datetime.now(timezone.utc).isoformat()))
    # Preserve a reviewed draft's historical evidence, but never present it as
    # current after another observation (including a negative recheck).
    report_id = conn.execute(select(report_identities.c.record_id).where(
        report_identities.c.fingerprint == fingerprint)).scalar_one_or_none()
    if report_id:
        # Preserve navigation to the existing draft without carrying forward its
        # contextual approval. The new observation still requires renewed review.
        payload['draft_report_id'] = report_id
        conn.execute(update(records).where(records.c.id == record_id).values(payload=payload))
        draft = dict(conn.execute(select(records.c.payload).where(records.c.id == report_id)).scalar_one())
        draft['evidence_state'] = 'superseded_requires_review'
        draft['submission_authorized'] = False
        conn.execute(update(records).where(records.c.id == report_id).values(payload=draft))
    audit(conn, result['owner_id'], 'controlled_finding_observed', record_id)
    return record_id
