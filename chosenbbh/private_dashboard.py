"""Narrow private reads, operation controls and one exact owner report checkpoint."""
import re
import json
from starlette.responses import JSONResponse


# Fixed reads and bounded owned-record projections; no filesystem or target URLs.
READS = frozenset({
    '/configuration-jobs', '/configuration-schedules', '/me', '/dashboard', '/healthz', '/records', '/actions', '/jobs', '/validation-jobs', '/finding-assessments', '/evolution-summary', '/platform-summary',
    '/software-improvements', '/spending', '/financial-observations', '/financial-source-summary', '/financial-reconciliations', '/report-deliveries', '/platform-report-observations', '/programme-review-preparations',
})

CONTROLS = {'/operations/pause': 'paused', '/operations/emergency-stop': 'stopped'}
QUESTION_PATH = '/assistant/questions'


def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('Duplicate control field')
        value[key] = item
    return value


# A single opaque attempt identifier; no arbitrary documents or nested paths.
DELIVERY_DETAIL = re.compile(r'/report-deliveries/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z', re.ASCII)
RECORD_DETAIL = re.compile(r'/records/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z', re.ASCII)
REPORT_DOCUMENT = re.compile(r'/records/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/(document|platform-draft)\Z', re.ASCII)
REPORT_REVISION_QUERY = re.compile(rb'revision=[1-9][0-9]{0,8}\Z', re.ASCII)
REPORT_PLATFORM_QUERY = re.compile(rb'platform=(?:hackerone|bugcrowd|intigriti|yeswehack)(?:&revision=[1-9][0-9]{0,8})?\Z', re.ASCII)
REPORT_HISTORY = re.compile(r'/records/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/revisions\Z', re.ASCII)
REPORT_OBSERVATION_QUERY = re.compile(rb'(?:platform=(?:hackerone|yeswehack)(?:&limit=(?:[1-9]|[1-9][0-9]|1[0-9]{2}|200))?|limit=(?:[1-9]|[1-9][0-9]|1[0-9]{2}|200))\Z', re.ASCII)
REPORT_HISTORY_QUERY = re.compile(rb'before_revision=[1-9][0-9]{0,8}\Z', re.ASCII)
REPORT_CHECKPOINT_READ = re.compile(r'/records/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/report-delivery-(preview|status)\Z', re.ASCII)
REPORT_CHECKPOINT_APPROVAL = re.compile(r'/records/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/report-delivery-approval\Z', re.ASCII)
REPORT_CHECKPOINT_QUERY = re.compile(rb'request_key=[A-Za-z0-9_-]{1,180}\Z', re.ASCII)
FINDING_EVIDENCE = re.compile(r'/records/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/evidence\Z', re.ASCII)
STRATEGY_REVIEW = re.compile(r'/records/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/strategy-review\Z', re.ASCII)
RECORD_KIND_QUERY = re.compile(rb'(?:kind=(?:finding|report|investigation|configuration_investigation|action|evolution)(?:&before_record=[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})?|before_record=[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\Z', re.ASCII)

SOFTWARE_READ = re.compile(r'/software-improvements/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:/(?:reviews|inspections))?\Z', re.ASCII)

PREPARATION_DETAIL = re.compile(r'/opportunities/[1-9][0-9]{0,29}/snapshots/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/review-preparation\Z', re.ASCII)
POLICY_DETAIL = re.compile(r'/opportunities/[1-9][0-9]{0,29}/snapshots/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/policy\Z', re.ASCII)
POLICY_QUERY = re.compile(rb'page=(?:[1-9]|[1-5][0-9]|6[0-6])\Z', re.ASCII)


class PrivateDashboardBoundary:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        path = scope.get('path', '')
        query = scope.get('query_string', b'')
        headers = scope.get('headers', [])
        policy = POLICY_DETAIL.fullmatch(path) is not None
        report = REPORT_DOCUMENT.fullmatch(path)
        history = REPORT_HISTORY.fullmatch(path) is not None
        checkpoint_read = REPORT_CHECKPOINT_READ.fullmatch(path)
        checkpoint_status = checkpoint_read is not None and checkpoint_read.group(1) == 'status'
        allowed_query = (query == b'' and not checkpoint_status) or (
            checkpoint_status and REPORT_CHECKPOINT_QUERY.fullmatch(query) is not None) or (
            path == '/records' and RECORD_KIND_QUERY.fullmatch(query) is not None) or (
            path == '/platform-report-observations' and REPORT_OBSERVATION_QUERY.fullmatch(query) is not None) or (
            path in {'/financial-observations','/financial-reconciliations'} and query == b'limit=20') or (
            policy and POLICY_QUERY.fullmatch(query) is not None) or (
            report is not None and (REPORT_REVISION_QUERY.fullmatch(query) is not None
                if report.group(1) == 'document' else REPORT_PLATFORM_QUERY.fullmatch(query) is not None)) or (
            history and REPORT_HISTORY_QUERY.fullmatch(query) is not None)
        bounded_headers = sum(len(k) + len(v) for k, v in headers) <= 8192
        checkpoint = REPORT_CHECKPOINT_APPROVAL.fullmatch(path) is not None
        if scope.get('method') == 'POST' and (path in CONTROLS or path == QUESTION_PATH or checkpoint):
            question = path == QUESTION_PATH
            limit = 1024 if checkpoint else 8192 if question else 64
            field = None if checkpoint else 'question' if question else CONTROLS[path]
            lengths = [v for k, v in headers if k.lower() == b'content-length']
            types = [v for k, v in headers if k.lower() == b'content-type']
            valid = (query == b'' and bounded_headers and len(lengths) == 1
                and re.fullmatch(rb'[1-9][0-9]{0,3}', lengths[0]) is not None
                and 1 <= int(lengths[0]) <= limit and len(types) == 1
                and types[0].split(b';', 1)[0].strip().lower() == b'application/json'
                and all(k.lower() != b'transfer-encoding' for k, v in headers))
            body = b''
            if valid:
                chunks = 0
                while True:
                    chunks += 1
                    message = await receive()
                    if message['type'] != 'http.request':
                        valid = False
                        break
                    body += message.get('body', b'')
                    if len(body) > limit or chunks > limit:
                        valid = False
                        break
                    if not message.get('more_body'):
                        break
                try:
                    data = json.loads(body.decode('utf-8'), object_pairs_hook=_unique)
                    if checkpoint:
                        shape = type(data) is dict and set(data) == {'preview_sha256', 'previewed_at', 'expires_at', 'request_key', 'human_review_confirmed'}
                        typed = shape and (type(data['preview_sha256']) is str and re.fullmatch('[0-9a-f]{64}', data['preview_sha256']) is not None
                            and type(data['previewed_at']) is int and type(data['expires_at']) is int
                            and 0 < data['previewed_at'] < data['expires_at'] <= data['previewed_at'] + 600
                            and type(data['request_key']) is str and re.fullmatch('[A-Za-z0-9_-]{1,180}', data['request_key']) is not None
                            and data['human_review_confirmed'] is True)
                    else:
                        shape = isinstance(data, dict) and set(data) == {field}
                        typed = shape and (isinstance(data[field], str) and 1 <= len(data[field]) <= 2000 and bool(data[field].strip())
                            if question else type(data[field]) is bool)
                    valid = valid and len(body) == int(lengths[0]) and typed
                except (ValueError, UnicodeError, KeyError, RecursionError):
                    valid = False
            if not valid:
                response = JSONResponse({'detail': 'Invalid bounded operation control'}, status_code=400,
                    headers={'Cache-Control': 'no-store'})
                return await response(scope, receive, send)
            consumed = False
            async def control_receive():
                nonlocal consumed
                if not consumed:
                    consumed = True
                    return {'type': 'http.request', 'body': body, 'more_body': False}
                return await receive()
            return await self.app(scope, control_receive, send)
        no_body = all(k.lower() != b'transfer-encoding' and (
            k.lower() != b'content-length' or v == b'0') for k, v in headers)
        if (scope.get('method') != 'GET' or (path not in READS and DELIVERY_DETAIL.fullmatch(path) is None and RECORD_DETAIL.fullmatch(path) is None and PREPARATION_DETAIL.fullmatch(path) is None and not policy and report is None and not history and FINDING_EVIDENCE.fullmatch(path) is None and STRATEGY_REVIEW.fullmatch(path) is None and SOFTWARE_READ.fullmatch(path) is None and checkpoint_read is None)
                or not allowed_query or not bounded_headers or not no_body):
            response = JSONResponse({'detail': 'Private dashboard preview: operational actions are unavailable'},
                status_code=503, headers={'Cache-Control': 'no-store'})
            return await response(scope, receive, send)
        # Reject even an unframed body; the public proxy separately bounds reads.
        message = await receive()
        if message['type'] != 'http.request' or message.get('body') or message.get('more_body'):
            response = JSONResponse({'detail': 'Request body unavailable'}, status_code=400,
                headers={'Cache-Control': 'no-store'})
            return await response(scope, receive, send)
        consumed = False

        async def empty_receive():
            nonlocal consumed
            if not consumed:
                consumed = True
                return message
            return await receive()

        return await self.app(scope, empty_receive, send)
