"""Record-level authorization shared by API queries and explicit collaboration."""
import time
import uuid
import json
from sqlalchemy import select, insert, update, delete, or_, and_, exists, func, case, cast, JSON

from .accounts import AccessDenied, audit
from .database import (records, access_grants, users, finding_identities,
    finding_observations, team_memberships)
from .teams import team_owner_id


def remove_cross_team_grants(conn) -> None:
    """Remove legacy grants whose record owner and recipient are not teammates."""
    owners = {row['id']: row['id'] for row in conn.execute(select(
        users.c.id).where(users.c.role == 'owner', users.c.active.is_(True)
        )).mappings()}
    owners.update({row['user_id']: row['owner_id'] for row in conn.execute(select(
        team_memberships.c.user_id, team_memberships.c.owner_id).join(
            users, users.c.id == team_memberships.c.user_id).where(
            team_memberships.c.active.is_(True), users.c.active.is_(True)
        )).mappings()})
    rows = conn.execute(select(access_grants.c.record_id,
        access_grants.c.user_id, records.c.owner_id).join(
            records, records.c.id == access_grants.c.record_id)).mappings().all()
    for row in rows:
        if (owners.get(row['owner_id']) is None
                or owners.get(row['owner_id']) != owners.get(row['user_id'])):
            conn.execute(delete(access_grants).where(
                access_grants.c.record_id == row['record_id'],
                access_grants.c.user_id == row['user_id']))


class ControlStore:
    def __init__(self, engine):
        self.engine = engine

    def _project(self,actor,row,*,reward_details=False):
        if row['kind']=='program' and reward_details:
            from .planning_rewards import project_reward_observations
            return project_reward_observations(self.engine,actor,row)
        if row['kind']=='action' and row['program_id'].startswith('bugcrowd-policy-review:'):
            from .bugcrowd_policy_tasks import project
            return project(self.engine,actor,row)
        if row['kind']=='action' and row['program_id'].startswith('intigriti-policy-review:'):
            from .bugcrowd_policy_tasks import project
            return project(self.engine,actor,row,platform='intigriti')
        return row

    def record(self, owner_id, program_id, kind, payload):
        """Internal ingestion only; HTTP clients cannot fabricate operational records."""
        if kind not in {"investigation", "finding", "report", "program", "action", "evolution"}:
            raise ValueError("Unsupported record kind")
        if not program_id:
            raise ValueError("Program identity required")
        identifier = str(uuid.uuid4())
        with self.engine.begin() as conn:
            conn.execute(insert(records).values(id=identifier, owner_id=owner_id,
                program_id=program_id, kind=kind, payload=payload, created_at=int(time.time())))
            audit(conn, owner_id, "record_created", identifier)
        return identifier

    def visible(self, actor):
        with self.engine.connect() as conn:
            owner_id = team_owner_id(conn, actor)
        owner_membership = team_memberships.alias('record_owner_membership')
        same_team = or_(records.c.owner_id == owner_id, exists(select(
            owner_membership.c.user_id).where(
            owner_membership.c.user_id == records.c.owner_id,
            owner_membership.c.owner_id == owner_id,
            owner_membership.c.active.is_(True))))
        granted = exists(select(access_grants.c.record_id).where(
            access_grants.c.record_id == records.c.id,
            access_grants.c.user_id == actor["id"])) & same_team
        condition = or_(records.c.owner_id == actor["id"], granted) & records.c.kind.not_in(
            ('model_analysis_request', 'model_analysis_plan'))
        if actor["role"] == "reviewer":
            condition = condition & records.c.kind.in_(["finding", "report"])
        from .source_evidence_retention import record_condition
        return condition & record_condition(self.engine.dialect.name)

    def list_records(self, actor, kind=None, *, summary_only=False, before_record=None):
        if type(summary_only) is not bool:
            raise ValueError('Explicit record projection required')
        if summary_only:
            return self._record_index(actor,kind,before_record)
        if before_record is not None:
            raise ValueError("Cursor requires compact record projection")
        query = select(records).where(self.visible(actor))
        if kind:
            query = query.where(records.c.kind == kind)
        with self.engine.connect() as conn:
            from .source_evidence_retention import readable_record
            rows=[dict(row) for row in conn.execute(query.order_by(records.c.created_at, records.c.id).limit(200)).mappings()
                if readable_record(conn,row)]
        return [self._project(actor,row) for row in rows]

    def _record_index(self, actor, kind, before_record=None):
        if before_record is not None:
            try:
                if str(uuid.UUID(before_record)) != before_record:raise ValueError()
            except (ValueError,TypeError,AttributeError):
                raise ValueError("Invalid record cursor")
        limits={'title':160,'rule_id':40,'action_type':40,'status':40,'submission_status':40}
        with self.engine.connect() as conn:
            if not conn.execute(select(users.c.id).where(users.c.id==actor['id'],
                users.c.active.is_(True),users.c.role==actor['role'],
                users.c.role.in_(['owner','researcher','reviewer']))).first():
                raise AccessDenied('Record index account unavailable')
            fields=[]
            for name,limit in limits.items():
                value=records.c.payload[name]
                string_type=(func.json_typeof(cast(value,JSON))=='string' if conn.dialect.name=='postgresql'
                    else func.json_type(records.c.payload,'$.'+name)=='text')
                fields.append(case((string_type,func.substr(value.as_string(),1,limit)),else_=None).label(name))
            from .source_evidence_retention import record_family_condition
            query=select(records.c.id,records.c.owner_id,records.c.kind,records.c.created_at,
                func.substr(records.c.program_id,1,160).label('program_id'),
                record_family_condition().label('_retained_source'),*fields).where(self.visible(actor))
            if kind:query=query.where(records.c.kind==kind)
            if before_record is not None:
                cursor_query=select(records.c.created_at,records.c.id).where(
                    records.c.id==before_record,self.visible(actor))
                if kind:cursor_query=cursor_query.where(records.c.kind==kind)
                cursor=conn.execute(cursor_query).first()
                if cursor is None:raise AccessDenied('Record cursor unavailable')
                query=query.where(or_(records.c.created_at<cursor.created_at,
                    and_(records.c.created_at==cursor.created_at,records.c.id<cursor.id)))
            rows=conn.execute(query.order_by(records.c.created_at.desc(),records.c.id.desc()).limit(201)).mappings().all()
            from .source_evidence_retention import readable_record
            checked=[]
            for row in rows:
                if not row['_retained_source']:
                    checked.append(row);continue
                full=conn.execute(select(records).where(records.c.id==row['id'])).mappings().one()
                if readable_record(conn,full):checked.append(row)
            rows=checked
            truncated=len(rows)>200
            result=[{'id':row['id'],'owner_id':row['owner_id'],'kind':row['kind'],
                'created_at':row['created_at'],'program_id':row['program_id'],
                'projection_profile':'private-record-index-v1','full_payload_included':False,
                'index_history_truncated':truncated,
                'payload':{name:row[name] for name in limits if row[name] is not None}}
                for row in rows[:200]]
            if len(json.dumps(result,ensure_ascii=False).encode('utf-8'))>524288:
                raise ValueError('Record index exceeds private-view limit')
            return result

    def owned_research_program(self, actor, identifier):
        """Metadata-only program resolution; shared records confer no financial access."""
        with self.engine.connect() as conn:
            program=conn.execute(select(records.c.program_id).join(users,users.c.id==records.c.owner_id).where(
                records.c.id==identifier,records.c.kind.in_(['investigation','model_analysis']),records.c.owner_id==actor['id'],
                users.c.active.is_(True),users.c.role==actor['role'],
                users.c.role.in_(['owner','researcher']))).scalar_one_or_none()
        if program is None:raise AccessDenied('Owned investigation review unavailable')
        return program

    def get_record(self, actor, identifier):
        with self.engine.connect() as conn:
            row = conn.execute(select(records).where(records.c.id == identifier, self.visible(actor))).mappings().first()
            from .source_evidence_retention import readable_record
            if row and not readable_record(conn,row):row=None
        if not row:
            raise AccessDenied("Record unavailable")
        return self._project(actor,dict(row),reward_details=True)

    def list_grants(self, actor, record_id):
        with self.engine.connect() as conn:
            owned = conn.execute(select(records.c.id).where(records.c.id == record_id,
                records.c.owner_id == actor['id'])).first()
            if actor['role'] == 'reviewer' or not owned:
                raise AccessDenied('Grant management unavailable')
            return [dict(row) for row in conn.execute(select(access_grants.c.user_id,
                users.c.email, users.c.role, users.c.active).join(users,
                users.c.id == access_grants.c.user_id).where(access_grants.c.record_id == record_id)
                .order_by(users.c.email, users.c.id).limit(200)).mappings()]

    def grant(self, actor, record_id, recipient_id):
        with self.engine.begin() as conn:
            # Serialize grant/revoke changes on the owned record in both databases.
            conn.execute(update(records).where(records.c.id == record_id,
                records.c.owner_id == actor['id']).values(created_at=records.c.created_at))
            record = conn.execute(select(records).where(records.c.id == record_id,
                records.c.owner_id == actor["id"])).mappings().first()
            recipient = conn.execute(select(users).where(users.c.id == recipient_id,
                users.c.active.is_(True))).mappings().first()
            if actor["role"] == "reviewer" or not record or not recipient:
                raise AccessDenied("Grant not permitted")
            if team_owner_id(conn, actor) != team_owner_id(conn, dict(recipient)):
                raise AccessDenied("Record access is limited to the owning team")
            if recipient["role"] == "reviewer" and record["kind"] not in {"finding", "report"}:
                raise AccessDenied("Reviewer access is restricted to findings and reports")
            if conn.execute(select(access_grants).where(access_grants.c.record_id == record_id,
                access_grants.c.user_id == recipient_id)).first():
                return
            conn.execute(insert(access_grants).values(record_id=record_id, user_id=recipient_id, created_by=actor["id"]))
            audit(conn, actor["id"], "record_access_granted", record_id + ":" + recipient_id)

    def revoke(self, actor, record_id, recipient_id):
        with self.engine.begin() as conn:
            conn.execute(update(records).where(records.c.id == record_id,
                records.c.owner_id == actor['id']).values(created_at=records.c.created_at))
            owned = conn.execute(select(records.c.id).where(records.c.id == record_id,
                records.c.owner_id == actor["id"])).first()
            if not owned or actor["role"] == "reviewer":
                raise AccessDenied("Revocation not permitted")
            removed = conn.execute(delete(access_grants).where(access_grants.c.record_id == record_id,
                access_grants.c.user_id == recipient_id))
            if removed.rowcount:
                audit(conn, actor["id"], "record_access_revoked", record_id + ":" + recipient_id)

    def finding_evidence(self, actor, identifier, *, latest_only=False):
        if type(latest_only) is not bool:
            raise ValueError('Explicit evidence projection required')
        if latest_only:
            return self._latest_evidence(actor, identifier)
        record = self.get_record(actor, identifier)
        if record["kind"] != "finding":
            raise AccessDenied("Finding unavailable")
        with self.engine.connect() as conn:
            from .source_evidence_retention import observation_condition
            rows = conn.execute(select(finding_observations).join(finding_identities,
                finding_identities.c.fingerprint == finding_observations.c.fingerprint).join(records,
                records.c.id == finding_identities.c.record_id).where(
                finding_identities.c.record_id == identifier, self.visible(actor),
                observation_condition(conn.dialect.name))
                .order_by(finding_observations.c.observed_at.desc()).limit(200)).mappings()
            from .source_evidence_retention import readable_observation
            return [dict(row) for row in rows if readable_observation(conn,row)]

    def _latest_evidence(self, actor, identifier):
        from .persistence import controlled_fingerprint, finding_fingerprint
        with self.engine.connect() as conn:
            active=conn.execute(select(users.c.id).where(users.c.id==actor['id'],
                users.c.active.is_(True),users.c.role==actor['role'],
                users.c.role.in_(['owner','researcher','reviewer']))).first()
            finding=conn.execute(select(records).where(records.c.id==identifier,
                records.c.kind=='finding',self.visible(actor))).mappings().first()
            if not active or not finding or not isinstance(finding['payload'],dict):
                raise AccessDenied('Finding unavailable')
            latest=finding['payload'].get('latest_investigation_id')
            parent=conn.execute(select(records).where(records.c.id==latest,
                records.c.kind=='investigation',records.c.owner_id==finding['owner_id'],
                records.c.program_id==finding['program_id'])).mappings().first()
            row=conn.execute(select(finding_observations).join(finding_identities,
                finding_identities.c.fingerprint==finding_observations.c.fingerprint).where(
                finding_identities.c.record_id==identifier,
                finding_observations.c.investigation_id==latest)).mappings().first()
            from .source_evidence_retention import observation_condition
            if row is not None and not conn.execute(select(finding_observations.c.id).where(
                    finding_observations.c.id==row['id'],observation_condition(conn.dialect.name))).first():
                raise AccessDenied('Latest finding evidence unavailable')
            from .source_evidence_retention import readable_record,readable_observation
            if (not readable_record(conn,finding) or row and not readable_observation(conn,row)
                    or not parent or not row or not isinstance(parent['payload'],dict)):
                raise AccessDenied('Latest finding evidence unavailable')
            source=parent['payload'];evidence=row['evidence']
            if source.get('owner_id')!=finding['owner_id'] or source.get('program_id')!=finding['program_id']:
                raise ValueError('Evidence source scope differs')
            try:
                if source.get('method')=='controlled_cross_account_read':
                    matching=evidence==source and controlled_fingerprint(source)==row['fingerprint']
                else:
                    candidates=source.get('findings')
                    if not isinstance(candidates,list) or len(candidates)>1000:
                        raise ValueError('Evidence source observations unavailable')
                    matching=any(isinstance(item,dict) and finding_fingerprint(source,item)==row['fingerprint']
                        and source.get('source_manifest',{}).get(item.get('component'))==item.get('source_sha256')
                        and evidence==dict(item,tool=source.get('tool'),tool_version=source.get('tool_version'),
                            policy_reference=source.get('policy_reference')) for item in candidates)
            except (KeyError,TypeError,AttributeError):
                raise ValueError('Evidence source structure unavailable') from None
            if not matching:
                raise ValueError('Evidence differs from its stored investigation')
            result=[dict(row,evidence_projection='latest-finding-observation-v1',history_included=False)]
            if len(json.dumps(result,ensure_ascii=False).encode('utf-8'))>262144:
                raise ValueError('Latest evidence exceeds private-view size limit')
            return result
