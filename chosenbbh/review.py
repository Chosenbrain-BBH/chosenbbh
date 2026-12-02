"""Auditable human assessments; annotations never establish automated validation."""
import time
import uuid
from sqlalchemy import select, update
from .accounts import AccessDenied, audit
from .control import ControlStore
from .source_evidence_retention import observation_condition,readable_record,readable_observation
from .database import records, users, finding_identities, finding_observations, finding_reviews, system_controls
from .persistence import conflict_insert
from .teams import team_owner_id

DECISIONS = {"false_positive", "insufficient_evidence", "needs_validation", "known_duplicate"}


class FindingReview:
    def __init__(self, engine):
        self.engine = engine
        self.control = ControlStore(engine)

    def _finding(self, conn, actor, identifier):
        active = conn.execute(select(users.c.id).where(users.c.id == actor["id"],
            users.c.active.is_(True), users.c.role == actor["role"])).first()
        record = conn.execute(select(records).join(finding_identities,
            finding_identities.c.record_id == records.c.id).where(records.c.id == identifier,
            records.c.kind == "finding", self.control.visible(actor))).mappings().first()
        if not active or not record or not readable_record(conn,record):
            raise AccessDenied("Finding unavailable")
        return record

    def assess(self, actor, identifier, observation_id, decision, rationale, request_key, duplicate_id=None):
        if decision not in DECISIONS or not rationale.strip() or len(rationale) > 10000 or not 1 <= len(request_key) <= 200:
            raise ValueError("Invalid finding assessment")
        if (decision == "known_duplicate") != bool(duplicate_id):
            raise ValueError("Duplicate assessments require a related finding")
        with self.engine.begin() as conn:
            # Hold live account and membership locks through the assessment so
            # revocation and reviewer writes have a single commit order.
            team_owner_id(conn, actor)
            # Serialize feedback publication with allocation/worker publication.
            # This records an annotation without resuming stopped operations.
            conn.execute(update(system_controls).where(system_controls.c.id == 'global')
                .values(emergency_stopped=system_controls.c.emergency_stopped))
            record = self._finding(conn, actor, identifier)
            if record["owner_id"] != actor["id"] and actor["role"] != "reviewer":
                raise AccessDenied("Assessment requires ownership or an assigned reviewer")
            observation = conn.execute(select(finding_observations).join(finding_identities,
                finding_identities.c.fingerprint == finding_observations.c.fingerprint).where(
                finding_identities.c.record_id == identifier, finding_observations.c.id == observation_id,
                observation_condition(conn.dialect.name))).mappings().first()
            if not observation or not readable_observation(conn,observation):
                raise ValueError("Observation is not evidence for this finding")
            if duplicate_id:
                duplicate = self._finding(conn, actor, duplicate_id)
                if duplicate_id == identifier or duplicate["owner_id"] != record["owner_id"] or duplicate["program_id"] != record["program_id"]:
                    raise ValueError("Duplicate must be a separate finding in the same research boundary")
            payload = {"decision": decision, "rationale": rationale.strip(), "duplicate_finding_id": duplicate_id,
                       "assessment_source": "human", "verification_status": "reviewer_assessment",
                       "automated_validation": False}
            review_id = str(uuid.uuid4())
            inserted = conn.execute(conflict_insert(conn, finding_reviews).values(id=review_id,
                finding_id=identifier, observation_id=observation_id, author_id=actor["id"], request_key=request_key,
                payload=payload, created_at=int(time.time())).on_conflict_do_nothing(
                    index_elements=[finding_reviews.c.finding_id, finding_reviews.c.author_id, finding_reviews.c.request_key])
                .returning(finding_reviews.c.id)).scalar_one_or_none()
            existing = conn.execute(select(finding_reviews).where(finding_reviews.c.finding_id == identifier,
                finding_reviews.c.author_id == actor["id"], finding_reviews.c.request_key == request_key)).mappings().one()
            if existing["payload"] != payload or existing["observation_id"] != observation_id:
                raise ValueError("Assessment request key already refers to different content")
            if inserted:
                audit(conn, actor["id"], "finding_assessed", inserted)
            return dict(existing)

    def history(self, actor, identifier):
        with self.engine.connect() as conn:
            team_owner_id(conn, actor)
            self._finding(conn, actor, identifier)
            result=[]
            for row in conn.execute(select(finding_reviews)
                .join(finding_observations,finding_observations.c.id==finding_reviews.c.observation_id).where(
                finding_reviews.c.finding_id == identifier,observation_condition(conn.dialect.name)).order_by(
                    finding_reviews.c.created_at.desc(), finding_reviews.c.id).limit(200)).mappings():
                observation=conn.execute(select(finding_observations).where(
                    finding_observations.c.id==row['observation_id'])).mappings().one()
                if readable_observation(conn,observation):result.append(dict(row))
            return result
