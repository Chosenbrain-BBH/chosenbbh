"""Bounded natural-language activity questions answered from private DB facts.

This is deterministic routing, not model inference. Questions are untrusted
input, never commands, retrieval URLs, SQL or external-provider requests.
"""
import re
from decimal import Decimal
from sqlalchemy import select
from .accounts import AccessDenied, audit
from .database import users
from .dashboard import Dashboard

TOPICS={
    'jobs':{'job','jobs','running','queued','activity','activities','investigation','investigations','operations','doing','working'},
    'findings':{'finding','findings','vulnerability','vulnerabilities','bugs','validated'},
    'reports':{'report','reports','draft','drafts','submitted','submission','submissions'},
    'money':{'earn','earned','earnings','income','money','paid','payment','payments','payout','payouts','receipt','receipts','bank','profit','bounty','bounties','cost','costs','spending','spent','budget','budgets'},
    'controls':{'pause','paused','stop','stopped','controls','emergency'},
    'health':{'health','healthy','alive','online','liveness','worker','workers','scheduler','schedulers'},
    'evolution':{'evolution','learning','learned','memory','improvement','improvements'},
    'platforms':{'platform','platforms','hackerone','bugcrowd','intigriti','yeswehack','connections'},
}


def answer(engine,actor,question):
    if type(question) is not str or not question.strip() or len(question)>2000:
        raise ValueError('Bounded activity question required')
    words=set(re.findall(r'[a-z]+',question.lower()))
    topics=[topic for topic,terms in TOPICS.items() if words&terms]
    snapshot=Dashboard(engine).snapshot(actor)
    facts=[];sentences=[]
    def fact(metric,value,basis):
        facts.append({'metric':metric,'value':value,'basis':basis})
    if 'jobs' in topics:
        fact('jobs',snapshot['jobs'],'owned_recorded_job_states')
        fact('discovery_jobs',snapshot['discovery_jobs'],'owned_recorded_discovery_job_states')
        fact('active_investigations',snapshot['active_investigations'],snapshot['active_investigations_basis'])
        sentences.append(f"Your records show {snapshot['active_investigations']} active investigations. Job states do not prove worker liveness.")
        for name,states in {**snapshot['jobs'],'discovery':snapshot['discovery_jobs']}.items():
            sentences.append(name.replace('_',' ').capitalize()+' jobs: '+(', '.join(f'{state}: {count}' for state,count in sorted(states.items())) or 'none recorded')+'.')
    if 'findings' in topics:
        for metric in ('suspected_findings','reproduced_findings_awaiting_context','validated_findings'):
            fact(metric,snapshot[metric],'owned_dashboard_finding_summary')
        sentences.append(f"Your records contain {snapshot['suspected_findings']} suspected findings and {snapshot['reproduced_findings_awaiting_context']} reproduced findings awaiting context review. A validated-finding total is unavailable in this summary.")
    if 'reports' in topics:
        for metric in ('private_report_drafts','acknowledged_submissions'):
            fact(metric,snapshot[metric],'owned_dashboard_report_summary')
        sentences.append(f"You have {snapshot['private_report_drafts']} recorded private report drafts. Acknowledged-submission totals are unavailable in this summary; drafts do not establish submission.")
    if 'money' in topics:
        for metric in ('confirmed_earnings','payments_received','pending_payments','net_realized_profit'):
            fact(metric,snapshot[metric],'financial_totals_unavailable_in_dashboard_summary')
        spending=snapshot['spending'];fact('spending',spending,spending['verification'])
        amount=Decimal(spending['recorded_usage_or_provider_cost'])/Decimal(1000000)
        held=Decimal(spending['reserved_maximum_cost'])/Decimal(1000000)
        sentences.append(f"Confirmed earnings, payments and realized profit totals are unavailable in this summary. Recorded usage/provider cost is USD {amount:.6f}; reserved maximum cost is USD {held:.6f}. These amounts are not invoice-reconciled expenses or bounty earnings.")
        from .financial_summary import summarize
        source_summary = summarize(engine, actor)
        fact('financial_source_summary', source_summary,
            'latest_retained_per_account_resource_with_conflict_and_history_holds')
        for row in source_summary['sources']:
            resource = row['resource']
            if row['latest_collection_ambiguous']:
                sentences.append(f"A latest retained {resource} collection has conflicting observations; its counts and payout amount are withheld.")
            else:
                sentences.append(f"One account's latest retained {resource} collection contains {row['object_count']} records. This is not an independently verified bank receipt or a complete account-history claim.")
            value = row['observed_sent_payout_usd_microunits']
            if resource == 'payouts' and value is not None:
                amount = Decimal(value) / Decimal(1000000)
                sentences.append(f"That account's platform-reported sent payouts in this collection total USD {amount:.6f}. They are source observations, not verified receipts or realized profit.")
        if source_summary['source_history_truncated']:
            sentences.append('The retained financial history exceeds the bounded review; payout amounts are withheld.')
    if 'controls' in topics:
        controls=snapshot['controls'];fact('controls',controls,'current_owned_pause_and_installation_stop_records')
        pause=('paused' if controls['paused'] is True else 'not paused' if controls['paused'] is False else 'unavailable')
        sentences.append('Your research pause state is '+pause+'; the installation emergency stop is '+('on' if controls['emergency_stopped'] else 'off')+'. No control was changed.')
    if 'health' in topics:
        fact('health',snapshot['health'],'database_response_and_recorded_process_activity_not_liveness_proof')
        sentences.append('The database answered this query. Worker and scheduler liveness are unverified; recorded process activity is available in the evidence.')
    if 'evolution' in topics:
        from .evolution_summary import summary
        history = summary(engine, actor)
        fact('evolution', history, 'owned_persisted_review_metrics_not_verified_model_accuracy')
        questions = sum(row['proposed_evidence_questions'] for row in history['investigations'])
        observations = sum(row['source_observations'] for row in history['investigations'])
        sentences.append(f"Recent owned source history includes {len(history['investigations'])} completed investigations and {observations} recorded source observations. Earlier advice proposed {questions} evidence questions. These questions are unverified review proposals, not measured model-accuracy improvement or verified software releases.")
    if 'platforms' in topics:
        from .platform_summary import summary
        history = summary(engine, actor)
        fact('platforms', history, 'owned_completed_read_receipts_not_current_credentials_or_entitlements')
        for platform in history['platforms']:
            recorded = sum(row['state'] == 'read_recorded' for row in platform['readers'])
            sentences.append(f"{platform['label']}: {recorded} reader operations have a stored completed response. This does not verify current credentials, account identity or testing/submission permission.")
    if not topics:
        sentences.append('I can answer questions about your recorded jobs, findings, report drafts, spending, pause/stop controls, system health, Evolution and Platforms. This question is not supported yet.')
    # Fence account authority after formatting, including unsupported questions.
    # Audit only fixed topic names, never question text or private fact values.
    with engine.begin() as conn:
        if not conn.execute(select(users.c.id).where(users.c.id==actor['id'],users.c.role==actor['role'],
                users.c.active.is_(True),users.c.role.in_(('owner','researcher')))).first():
            raise AccessDenied('Private activity answers unavailable')
        audit(conn,actor['id'],'activity_question_answered','+'.join(topics) or 'unsupported')
    return {'version':'private-activity-answer-v1','observed_at':snapshot['observed_at'],
        'scope':snapshot['scope'],'mode':'database_facts','supported':bool(topics),
        'topics':topics,'answer':'\n\n'.join(sentences),'evidence':facts,
        'model_used':False,'external_requests_performed':False,'actions_performed':False}
