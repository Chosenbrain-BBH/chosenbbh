"""Apps OAuth hunter-report metadata; no status decisions, finance or submission."""
from dataclasses import dataclass
import hashlib,json,re
from urllib.parse import urlencode
from .hackerone_discovery import MAX_BYTES,_pairs
from .hackerone_reports import timestamp

ORIGIN='https://apps.yeswehack.com'
VERSION='yeswehack-apps-hunter-report-page-v1'

@dataclass(frozen=True)
class ReportListRequest:
    page:int=1
    size:int=20
    def __post_init__(self):
        if type(self.page) is not int or not 1<=self.page<=10000 or type(self.size) is not int or not 1<=self.size<=100:
            raise ValueError('Bounded hunter report request required')
    @property
    def url(self):
        return ORIGIN+'/v2/hunter/reports?'+urlencode([('page',self.page),('resultsPerPage',self.size),
            ('filter[sortBy]','changedAt'),('filter[order]','DESC')])
    @property
    def object_limit(self):return self.size


def decode_page(body,request):
    if type(request) is not ReportListRequest or type(body) is not bytes or not 0<len(body)<=MAX_BYTES:
        raise ValueError('Bounded Apps report page required')
    ReportListRequest(request.page,request.size)
    try:
        data=json.loads(body,object_pairs_hook=_pairs,parse_constant=lambda _:(_ for _ in ()).throw(ValueError()))
        if type(data) is not dict or 'errors' in data or type(data['items']) is not list or len(data['items'])>request.size:
            raise ValueError('Report page envelope differs')
        pagination=data['pagination']
        if type(pagination) is not dict:raise ValueError('Pagination required')
        page,pages,size,total=[pagination[key] for key in ('page','nb_pages','results_per_page','nb_results')]
        if (any(type(n) is not int for n in (page,pages,size,total)) or page!=request.page
                or size!=request.size or not 0<=pages<=10000 or not 0<=total<=1000000
                or (pages not in (0,1) if total==0 else pages!=(total+size-1)//size) or page>max(1,pages)
                or len(data['items'])!=max(0,min(size,total-(page-1)*size))):
            raise ValueError('Consistent bounded report pagination required')
        rows=[];seen=set()
        for item in data['items']:
            identifier=item['id'];state=item['status']['workflow_state'];slug=item['program']['slug']
            if (type(identifier) is not int or not 1<=identifier<=10**18 or identifier in seen
                    or type(state) is not str or not re.fullmatch('[a-z][a-z0-9_]{0,63}',state)
                    or type(slug) is not str or not re.fullmatch('[a-z0-9][a-z0-9-]{0,199}',slug)):
                raise ValueError('Report identity, state or program differs')
            seen.add(identifier)
            rows.append({'report_id':str(identifier),'workflow_state':state,'program_slug':slug,
                'created_at':timestamp(item['created_at'],required=True),
                'changed_at':timestamp(item['changed_at'],required=True)})
    except (KeyError,TypeError,UnicodeError,AttributeError,RecursionError,ArithmeticError):
        raise ValueError('Invalid minimized Apps report page') from None
    return {'version':VERSION,'source_url':request.url,'response_sha256':hashlib.sha256(body).hexdigest(),
        'objects':rows,'next_request':ReportListRequest(page+1,size) if page<pages else None,
        'advertised_object_count':total,
        'source_authenticity_verified':False,'account_identity_verified':False,
        'local_submission_linked':False,'atomic_account_snapshot_verified':False,
        'financial_data':None,'training_truth':False,'submission_authorized':False,'testing_authorized':False}
