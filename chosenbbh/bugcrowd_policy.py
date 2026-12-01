"""Bounded documented program/engagement policy graph; source text is untrusted.

No durable consent, persistence, entitlement, testing, submission or earned money.
Remote links never choose a request. Missing count metadata remains unverified.
"""
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import uuid
from urllib.parse import urlencode
from .bugcrowd_discovery import ORIGIN, MAX_BYTES, _pairs

VERSION = 'bugcrowd-policy-graph-v1'
MAX_ENGAGEMENTS = 99
MAX_TOTAL_BYTES = 8 * 1048576
FALSE_FIELDS = {'source_authenticity_verified', 'platform_account_identity_verified',
    'researcher_access_verified', 'complete_policy_verified', 'testing_authorized',
    'submission_authorized', 'reward_eligibility_verified', 'currency_verified',
    'confirmed_award', 'training_truth', 'atomic_snapshot_verified'}
REWARDS = tuple('p'+str(priority)+'_'+bound+'_cents' for priority in range(1, 6)
    for bound in ('min', 'max')) + ('program_max_cents',)


def identity(value):
    if type(value) is not str or len(value) != 36:
        raise ValueError('Canonical policy resource UUID required')
    parsed = uuid.UUID(value)
    if not parsed.int or str(parsed) != value:
        raise ValueError('Canonical nonzero policy resource UUID required')
    return value


@dataclass(frozen=True)
class PolicyRequest:
    resource: str
    identity: str

    def __post_init__(self):
        if self.resource not in ('program', 'engagement') or type(self.resource) is not str:
            raise ValueError('Exact policy resource required')
        identity(self.identity)

    @property
    def object_limit(self): return 1

    @property
    def url(self):
        if self.resource == 'program':
            fields = {'fields[program]':'code,name,engagements', 'fields[engagement]':'code', 'include':'engagements'}
        else:
            fields = {'fields[engagement]':'code,state,starts_at,ends_at,updated_at,engagement_type,engagement_brief',
                'fields[engagement_brief]':'name,description,additional_information,targets_overview,safe_harbor_status,coordinated_disclosure,collaboration_enabled,engagement,engagement_brief_target_groups',
                'fields[target_group]':'name,description,in_scope,engagement_brief,targets,reward_range',
                'fields[target]':'name,category', 'fields[reward_range]':','.join(REWARDS),
                'include':'engagement_brief,engagement_brief.engagement_brief_target_groups,engagement_brief.engagement_brief_target_groups.targets,engagement_brief.engagement_brief_target_groups.reward_range'}
        return ORIGIN+'/'+self.resource+'s/'+self.identity+'?'+urlencode(fields)


def _text(value, maximum, nullable=False):
    if value is None and nullable: return value
    if (type(value) is not str or len(value.encode('utf-8')) > maximum
            or any(ord(c) < 32 and c not in '\n\r\t' or ord(c) == 127 for c in value)):
        raise ValueError('Bounded policy text required')
    return value


def _attributes(resource, value):
    if type(value) is not dict: raise ValueError('Policy attributes required')
    fields = {
        'program': {'code':(200,False), 'name':(2000,False)},
        'engagement': {'code':(200,False), 'state':(200,False)},
        'engagement_brief': {'name':(2000,False), 'description':(65536,True),
            'additional_information':(65536,True), 'targets_overview':(65536,True), 'safe_harbor_status':(200,False)},
        'target_group': {'name':(2000,True), 'description':(65536,True)},
        'target': {'name':(4096,False), 'category':(200,False)},
        'reward_range': {}}
    result = {key:_text(value[key], size, nullable) for key,(size,nullable) in fields[resource].items() if key in value}
    required = {'program':('code',), 'engagement':('code','state'),
        'engagement_brief':('name',), 'target_group':(), 'target':('name','category'), 'reward_range':()}[resource]
    if any(key not in result or not result[key].strip() for key in required):
        raise ValueError('Required policy identity attributes unavailable')
    bools = {'target_group':('in_scope',), 'engagement_brief':('coordinated_disclosure','collaboration_enabled')}.get(resource, ())
    for key in bools:
        if key not in value and resource == 'engagement_brief': continue
        if type(value.get(key)) is not bool: raise ValueError('Exact observed policy boolean required')
        result[key] = value[key]
    if resource == 'engagement':
        for key in ('starts_at','ends_at','updated_at'):
            if key not in value: continue
            selected = value[key]
            if selected is None and key == 'updated_at': raise ValueError('Observed update time cannot be null')
            if selected is not None:
                _text(selected, 64)
                parsed = datetime.fromisoformat(selected.replace('Z','+00:00'))
                if parsed.utcoffset() is None: raise ValueError('Policy time must include timezone')
            result[key] = selected
        if 'engagement_type' in value:
            configuration = value['engagement_type']
            if type(configuration) is not dict: raise ValueError('Observed engagement configuration required')
            selected = {}
            for key in ('name','reward_allocation_type'):
                if key in configuration: selected[key] = _text(configuration[key], 200)
            for key in ('allowed_methodologies','allowed_participations','enabled_reports'):
                if key not in configuration: continue
                rows = configuration[key]
                if type(rows) is not list or len(rows) > 100: raise ValueError('Bounded observed method list required')
                selected[key] = [_text(row,200) for row in rows]
                if len(set(selected[key])) != len(rows): raise ValueError('Repeated observed method')
            result['engagement_type'] = selected
    if resource == 'reward_range':
        for key in REWARDS:
            if key not in value: continue
            amount = value[key]
            if amount is not None and (type(amount) is not int or not 2000 <= amount <= 10**15):
                raise ValueError('Bounded nullable source reward cents required')
            result[key] = amount
        for priority in range(1,6):
            low, high = (result.get('p'+str(priority)+'_'+bound+'_cents') for bound in ('min','max'))
            if low is not None and high is not None and low > high: raise ValueError('Reward range is contradictory')
    return result


def _node(row, resource, expected=None):
    if type(row) is not dict or row.get('type') != resource:
        raise ValueError('Expected policy graph resource required')
    selected = identity(row['id'])
    if expected is not None and selected != expected: raise ValueError('Policy graph identity differs')
    return {'id':selected, 'attributes':_attributes(resource,row['attributes'])}


def _relation(row, name, resource, many=False):
    relation = row['relationships'][name]
    if type(relation) is not dict: raise ValueError('Policy relationship required')
    data = relation['data']
    if not many:
        if data is None: return None
        if type(data) is not dict or data.get('type') != resource: raise ValueError('Typed policy linkage required')
        return identity(data['id'])
    if type(data) is not list or len(data) > 100: raise ValueError('Bounded policy relationship required')
    ids = []
    for link in data:
        if type(link) is not dict or link.get('type') != resource: raise ValueError('Typed policy linkage required')
        ids.append(identity(link['id']))
    if len(set(ids)) != len(ids): raise ValueError('Repeated policy relationship')
    meta = relation.get('links',{}).get('related',{}).get('meta')
    if meta is not None:
        if (type(meta) is not dict or type(meta.get('count')) is not int
                or type(meta.get('total_hits')) is not int or meta['count'] != len(ids)
                or meta['total_hits'] < meta['count'] or meta['total_hits'] > 10000):
            raise ValueError('Policy relationship count differs')
        meta = {'count':meta['count'], 'total_hits':meta['total_hits']}
    return ids, meta


def decode_page(request, body):
    if type(request) is not PolicyRequest or type(body) is not bytes or not 1 <= len(body) <= MAX_BYTES:
        raise ValueError('Exact policy request and bounded bytes required')
    request = PolicyRequest(request.resource, request.identity)
    try:
        wire = json.loads(body.decode('utf-8'),object_pairs_hook=_pairs,
            parse_constant=lambda _:(_ for _ in ()).throw(ValueError('Nonfinite policy wire data')))
        root = wire['data']; result = _node(root,request.resource,request.identity)
        if request.resource == 'program':
            ids, meta = _relation(root,'engagements','engagement',True)
            result.update(engagement_ids=ids, engagement_count_metadata=meta,
                relationship_coverage_verified=meta is not None and meta['total_hits']==len(ids))
        else:
            included = wire.get('included',[])
            if type(included) is not list or len(included) > 2000: raise ValueError('Bounded included policy resources required')
            indexed = {}
            for row in included:
                if type(row) is not dict: raise ValueError('Included resource must be an object')
                resource = row.get('type')
                if resource not in ('engagement_brief','target_group','target','reward_range'): continue
                key = (resource,identity(row['id']))
                if key in indexed: raise ValueError('Repeated included resource')
                indexed[key] = row
            def resolve(resource, selected):
                return indexed[(resource,selected)]
            brief_id = _relation(root,'engagement_brief','engagement_brief')
            brief, coverage = None, False
            if brief_id is not None:
                raw = resolve('engagement_brief',brief_id); brief = _node(raw,'engagement_brief')
                if _relation(raw,'engagement','engagement') != request.identity: raise ValueError('Brief parent differs')
                groups, meta = _relation(raw,'engagement_brief_target_groups','target_group',True)
                coverage = meta is not None and meta['total_hits']==len(groups)
                brief.update(groups=[], engagement_id=request.identity, group_count_metadata=meta)
                for selected in groups:
                    raw_group = resolve('target_group',selected); group = _node(raw_group,'target_group')
                    if _relation(raw_group,'engagement_brief','engagement_brief') != brief_id: raise ValueError('Target group parent differs')
                    targets, meta = _relation(raw_group,'targets','target',True)
                    coverage = coverage and meta is not None and meta['total_hits']==len(targets)
                    group.update(brief_id=brief_id,target_count_metadata=meta)
                    group['targets'] = [_node(resolve('target',i),'target') for i in targets]
                    reward = _relation(raw_group,'reward_range','reward_range')
                    group['reward_range'] = None if reward is None else _node(resolve('reward_range',reward),'reward_range')
                    brief['groups'].append(group)
            result.update(brief=brief, relationship_coverage_verified=coverage)
    except (KeyError, TypeError, AttributeError, UnicodeError, RecursionError):
        raise ValueError('Policy graph linkage or content unavailable') from None
    return dict(version=VERSION, objects=[result], source_url=request.url,
        response_sha256=hashlib.sha256(body).hexdigest(), **dict.fromkeys(FALSE_FIELDS,False))


def _digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=False,
        separators=(',',':'),allow_nan=False).encode()).hexdigest()


def validate_collection(value):
    def node(row, resource, extra=()):
        if type(row) is not dict or set(row) != {'id','attributes'} | set(extra):
            raise ValueError('Exact minimized policy node required')
        identity(row['id'])
        if _attributes(resource,row['attributes']) != row['attributes']:
            raise ValueError('Unselected policy attributes retained')
    def counted(rows, meta):
        if type(rows) is not list or len(rows) > 100:
            raise ValueError('Bounded policy nodes required')
        ids = [identity(row['id'] if type(row) is dict else row) for row in rows]
        if len(set(ids)) != len(ids): raise ValueError('Repeated policy node')
        if meta is None: return False
        if (type(meta) is not dict or set(meta) != {'count','total_hits'}
                or type(meta['count']) is not int or type(meta['total_hits']) is not int
                or meta['count'] != len(rows) or not len(rows) <= meta['total_hits'] <= 10000):
            raise ValueError('Policy count commitment differs')
        return meta['total_hits'] == len(rows)
    try:
        fields = {'version','platform','resource','program','engagements','pages','response_bytes',
            'observed_relationships_resolved','advertised_relationship_coverage_verified','collection_sha256'} | FALSE_FIELDS
        if (type(value) is not dict or set(value) != fields or value['version'] != VERSION
                or value['platform'] != 'bugcrowd' or value['resource'] != 'policy_graph'
                or value['observed_relationships_resolved'] is not True
                or any(value[k] is not False for k in FALSE_FIELDS)):
            raise ValueError('Policy collection claim boundary differs')
        program = value['program']
        node(program,'program',('engagement_ids','engagement_count_metadata','relationship_coverage_verified'))
        complete = counted(program['engagement_ids'],program['engagement_count_metadata'])
        if program['relationship_coverage_verified'] is not complete:
            raise ValueError('Program relationship coverage differs')
        engagements = value['engagements']
        if (type(engagements) is not list or len(engagements) > MAX_ENGAGEMENTS
                or [e['id'] for e in engagements] != program['engagement_ids']):
            raise ValueError('Policy engagement traversal differs')
        for engagement in engagements:
            node(engagement,'engagement',('brief','relationship_coverage_verified'))
            brief = engagement['brief']; covered = False
            if brief is not None:
                node(brief,'engagement_brief',('engagement_id','group_count_metadata','groups'))
                if brief['engagement_id'] != engagement['id']: raise ValueError('Brief parent commitment differs')
                covered = counted(brief['groups'],brief['group_count_metadata'])
                targets_seen, rewards_seen = {}, {}
                for group in brief['groups']:
                    node(group,'target_group',('brief_id','target_count_metadata','targets','reward_range'))
                    if group['brief_id'] != brief['id']: raise ValueError('Group parent commitment differs')
                    group_coverage = counted(group['targets'],group['target_count_metadata'])
                    covered = covered and group_coverage
                    for target in group['targets']:
                        node(target,'target')
                        if target['id'] in targets_seen and targets_seen[target['id']] != target:
                            raise ValueError('Conflicting target metadata in one response')
                        targets_seen[target['id']] = target
                    reward = group['reward_range']
                    if reward is not None:
                        node(reward,'reward_range')
                        if reward['id'] in rewards_seen and rewards_seen[reward['id']] != reward:
                            raise ValueError('Conflicting source reward metadata')
                        rewards_seen[reward['id']] = reward
            if engagement['relationship_coverage_verified'] is not covered:
                raise ValueError('Engagement relationship coverage differs')
            complete = complete and covered
        if value['advertised_relationship_coverage_verified'] is not complete:
            raise ValueError('Policy coverage claim differs')
        requests = [PolicyRequest('program',program['id'])] + [PolicyRequest('engagement',e['id']) for e in engagements]
        pages = value['pages']; total = 0
        if type(pages) is not list or len(pages) != len(requests): raise ValueError('Policy page count differs')
        for page,request in zip(pages,requests):
            if (type(page) is not dict or set(page) != {'resource','identity','source_url','response_sha256','response_bytes'}
                    or page['resource'] != request.resource or page['identity'] != request.identity
                    or page['source_url'] != request.url or type(page['response_bytes']) is not int
                    or not 1 <= page['response_bytes'] <= MAX_BYTES
                    or type(page['response_sha256']) is not str or len(page['response_sha256']) != 64
                    or any(c not in '0123456789abcdef' for c in page['response_sha256'])):
                raise ValueError('Policy source page commitment differs')
            total += page['response_bytes']
        if type(value['response_bytes']) is not int or value['response_bytes'] != total or total > MAX_TOTAL_BYTES:
            raise ValueError('Policy byte accounting differs')
        unsigned = dict(value); commitment = unsigned.pop('collection_sha256')
        if type(commitment) is not str or commitment != _digest(unsigned): raise ValueError('Policy commitment differs')
    except (KeyError, TypeError, AttributeError, UnicodeError, RecursionError):
        raise ValueError('Invalid minimized policy graph collection') from None


def collect(request, *, read, checkpoint, max_engagements=20, max_bytes=MAX_TOTAL_BYTES):
    if type(request) is not PolicyRequest or request.resource != 'program':
        raise ValueError('Policy collection must start with exact program request')
    request = PolicyRequest(request.resource,request.identity)
    if (not callable(read) or not callable(checkpoint) or type(max_engagements) is not int
            or not 1 <= max_engagements <= MAX_ENGAGEMENTS or type(max_bytes) is not int
            or not 1 <= max_bytes <= MAX_TOTAL_BYTES):
        raise ValueError('Bounded policy callbacks and budgets required')
    pages, total = [], 0
    def page(selected):
        nonlocal total
        checkpoint(); body = read(selected); checkpoint()
        result = decode_page(selected,body); total += len(body)
        if total > max_bytes: raise ValueError('Policy collection byte budget exceeded')
        pages.append({'resource':selected.resource,'identity':selected.identity,'source_url':selected.url,
            'response_sha256':result['response_sha256'],'response_bytes':len(body)})
        return result['objects'][0]
    program = page(request)
    if len(program['engagement_ids']) > max_engagements: raise ValueError('Program engagements exceed reviewed budget')
    engagements = [page(PolicyRequest('engagement',i)) for i in program['engagement_ids']]
    result = dict(version=VERSION, platform='bugcrowd', resource='policy_graph',
        program=program, engagements=engagements, pages=pages, response_bytes=total,
        observed_relationships_resolved=True,
        advertised_relationship_coverage_verified=program['relationship_coverage_verified'] and
            all(e['relationship_coverage_verified'] for e in engagements), **dict.fromkeys(FALSE_FIELDS,False))
    result['collection_sha256'] = _digest(result)
    validate_collection(result)
    checkpoint()
    return result
