"""Fixed-endpoint Responses adapter; never activated by import/default workers.

Trusted factories must wrap this provider with BudgetedModelProvider and the
persisted egress gate. A model-specific upper-bound token counter is mandatory.
No SDK retries, proxies, tools, conversations or provider response logging.
"""
import http.client
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import threading
import time

from .policy import require_public_addresses
from .resolution import resolve_public_addresses, ResolutionFailed
from .reasoning import ModelRequest, ModelResponse, SYSTEM_INSTRUCTION, _no_duplicate_keys
from .go_reasoning import INSTRUCTION as GO_SYSTEM_INSTRUCTION
from .tool_adapters.triage import SYSTEM_INSTRUCTION as TOOL_ADVISORY_SYSTEM_INSTRUCTION

HOST = 'api.openai.com'
ORIGIN = 'https://api.openai.com:443'
PATH = '/v1/responses'
COUNT_PATH = '/v1/responses/input_tokens'
MAX_RESPONSE_BYTES = 262144
DAYBREAK_BLUE_MODEL = 'gpt-6-sol'
DAYBREAK_BLUE_PROGRAM = 'daybreak_blue'


class ProviderFailed(RuntimeError):
    pass


def read_private_file(path, max_bytes):
    """Bounded owner-only local file; paths never come from HTTP clients."""
    if type(max_bytes) is not int or not 1 <= max_bytes <= 65536:
        raise ValueError('Invalid private-file limit')
    path = Path(path)
    if not path.is_absolute() or any(parent.is_symlink() for parent in (path, *path.parents)):
        raise ValueError('Provider key requires an absolute non-symlink path')
    descriptor = None
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) & 0o077 or not 1 <= info.st_size <= max_bytes):
            raise ValueError('Provider key requires an owner-only regular file')
        with os.fdopen(descriptor, 'rb') as source:
            descriptor = None
            value = source.read(max_bytes + 1)
        if len(value) > max_bytes:
            raise ValueError('Private file exceeds its allowance')
        return value
    except (OSError, UnicodeError):
        raise ValueError('Private provider key unavailable') from None
    finally:
        if descriptor is not None:
            os.close(descriptor)


def load_private_key(path):
    """Never infer a key from chat, ordinary config or ambient environment."""
    try:
        value = read_private_file(path, 4096).decode('ascii').strip()
        if not 1 <= len(value) <= 4096 or any(ord(c) <= 32 or ord(c) >= 127 for c in value):
            raise ValueError('Invalid private provider key')
        return value
    except UnicodeError:
        raise ValueError('Private provider key unavailable') from None


def _cyber_access_program(model, cyber_access_program):
    if cyber_access_program is None:
        return None
    if model != DAYBREAK_BLUE_MODEL or cyber_access_program != DAYBREAK_BLUE_PROGRAM:
        raise ValueError('Unsupported provider cyber access program')
    return cyber_access_program


def encode_request(model, request, *, cyber_access_program=None):
    # Each instruction has one reviewed limit tuple. Mixing a trusted prompt
    # with another profile would bypass the corresponding dispatch bounds.
    profiles = (
        (SYSTEM_INSTRUCTION, 12000, 30, 20000, 2000),
        (GO_SYSTEM_INSTRUCTION, 12000, 30, 20000, 2000),
        (TOOL_ADVISORY_SYSTEM_INSTRUCTION, 6000, 20, 2000, 1000),
    )
    if (not isinstance(model, str) or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,199}', model)
            or not isinstance(request, ModelRequest)
            or type(request.system_instruction) is not str
            or any(type(value) is not int for value in (
                request.max_output_bytes, request.timeout_seconds,
                request.max_input_tokens, request.max_output_tokens))
            or (request.system_instruction, request.max_output_bytes,
                request.timeout_seconds, request.max_input_tokens,
                request.max_output_tokens) not in profiles
            or not isinstance(request.evidence_json, str)
            or len(request.evidence_json.encode('utf-8')) > 16384):
        raise ValueError('Unsupported provider request profile')
    cyber_access_program = _cyber_access_program(model, cyber_access_program)
    payload = {'model': model, 'instructions': request.system_instruction,
        'input': [{'role': 'user', 'content': [{'type': 'input_text', 'text': request.evidence_json}]}],
        'max_output_tokens': request.max_output_tokens, 'store': False, 'stream': False,
        'background': False, 'tools': [], 'tool_choice': 'none', 'truncation': 'disabled',
        'service_tier': 'default'}
    if cyber_access_program is not None:
        payload['access_programs'] = {'cyber': cyber_access_program}
    return json.dumps(payload, ensure_ascii=True, allow_nan=False, separators=(',', ':')).encode('utf-8')


def decode_response(body, model, request, *, cyber_access_program=None):
    """Return billable usage even for incomplete/refused advice; no raw retention."""
    try:
        if not isinstance(body, bytes) or len(body) > MAX_RESPONSE_BYTES:
            raise ValueError()
        value = json.loads(body, object_pairs_hook=_no_duplicate_keys,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        cyber_access_program = _cyber_access_program(model, cyber_access_program)
        selected_access_programs = value.get('access_programs')
        if (not isinstance(value, dict) or value.get('object') != 'response' or value.get('model') != model
                or not isinstance(value.get('id'), str) or not re.fullmatch(r'resp_[a-zA-Z0-9_-]{1,180}', value['id'])
                or value.get('service_tier') != 'default' or value.get('store') is not False
                or value.get('status') not in {'completed', 'incomplete', 'failed'}
                or cyber_access_program is not None and (
                    not isinstance(selected_access_programs, dict)
                    or selected_access_programs.get('cyber') != cyber_access_program)):
            raise ValueError()
        usage = value['usage']
        for field in ('input_tokens', 'output_tokens', 'total_tokens'):
            if type(usage[field]) is not int or not 0 <= usage[field] <= 2000000:
                raise ValueError()
        if usage['total_tokens'] != usage['input_tokens'] + usage['output_tokens']:
            raise ValueError()
        # Separate cache-write billing is not represented by the reviewed two-rate
        # policy. Refuse it rather than silently under-accounting a new charge class.
        detail = usage.get('input_tokens_details', {})
        if type(detail.get('cache_write_tokens', 0)) is not int or detail.get('cache_write_tokens', 0) != 0:
            raise ValueError()
        for details, key, total in ((detail, 'cached_tokens', usage['input_tokens']),
                (usage.get('output_tokens_details', {}), 'reasoning_tokens', usage['output_tokens'])):
            count = details.get(key, 0)
            if type(count) is not int or not 0 <= count <= total:
                raise ValueError()
        output = value['output']
        if not isinstance(output, list):
            raise ValueError()
        text = []
        eligible = value['status'] == 'completed' and value.get('error') is None
        for item in output:
            if not isinstance(item, dict):
                raise ValueError()
            if item.get('type') == 'reasoning':
                continue  # Never save or execute internal reasoning content.
            if item.get('type') != 'message' or item.get('role') != 'assistant':
                # An unexpected built-in tool may introduce charges outside the
                # two-rate quote. Preserve the uncertain hold, never rate it as
                # ordinary text-only use.
                raise ValueError()
            if item.get('status') != 'completed' or not isinstance(item.get('content'), list):
                eligible = False
                continue
            for content in item['content']:
                if not isinstance(content, dict) or content.get('type') != 'output_text':
                    eligible = False
                elif isinstance(content.get('text'), str):
                    text.append(content['text'])
                else:
                    raise ValueError()
        advice = ''.join(text)
        if not eligible or len(advice.encode('utf-8')) > request.max_output_bytes:
            advice = ''  # Budget wrapper still accounts usage; advice parser rejects.
        return ModelResponse(advice, usage['input_tokens'], usage['output_tokens'],
            provider_id='openai', model_id=model, request_sha256=request.request_sha256,
            receipt_reference=value['id'])
    except (ValueError, TypeError, KeyError, AttributeError, UnicodeError, RecursionError):
        raise ProviderFailed('Provider response identity or usage unavailable') from None


class ResponsesProvider:
    provider_id = 'openai'
    destination_origin = ORIGIN

    def __init__(self, model, *, key_path, input_token_upper_bound,
                 cyber_access_program=None):
        if not callable(input_token_upper_bound):
            raise ValueError('A reviewed model-specific input token upper bound is required')
        self.model_id = model
        self._key_path = Path(key_path)
        self._token_bound = input_token_upper_bound
        self._cyber_access_program = _cyber_access_program(model, cyber_access_program)

    def complete(self, request, *, checkpoint):
        if not callable(checkpoint):
            raise ValueError('Live dispatch checkpoint required')
        checkpoint()
        payload = encode_request(self.model_id, request,
            cyber_access_program=self._cyber_access_program)
        # Counter includes model framing/instructions, not just evidence text.
        count = self._token_bound(self.model_id, payload)
        if type(count) is not int or not 1 <= count <= request.max_input_tokens:
            raise ValueError('Encoded provider input exceeds its reviewed token bound')
        key = load_private_key(self._key_path)
        checkpoint()
        body = self._post(payload, key, checkpoint, request.timeout_seconds)
        # Account known usage before post-response revocation checks in the wrapper.
        return decode_response(body, self.model_id, request,
            cyber_access_program=self._cyber_access_program)

    def _post(self, payload, key, checkpoint, timeout, *, path=PATH):
        if path not in {PATH, COUNT_PATH}:
            raise ValueError('Unsupported fixed provider endpoint')
        max_bytes = 4096 if path == COUNT_PATH else MAX_RESPONSE_BYTES
        deadline = time.monotonic() + timeout
        raw = connection = response = timer = None
        def live():
            checkpoint()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ProviderFailed('Provider request deadline exceeded')
            return remaining
        try:
            addresses = require_public_addresses(list(resolve_public_addresses(HOST, 443,
                timeout=min(5, live()), cancellation_check=live)))
            address = ipaddress.ip_address(addresses[0])
            raw = socket.socket(socket.AF_INET6 if address.version == 6 else socket.AF_INET, socket.SOCK_STREAM)
            raw.settimeout(live())
            raw.connect((str(address), 443, 0, 0) if address.version == 6 else (str(address), 443))
            if ipaddress.ip_address(raw.getpeername()[0]) != address:
                raise ProviderFailed('Provider peer address changed')
            context = ssl.create_default_context()
            context.keylog_filename = None
            context.set_alpn_protocols(['http/1.1'])
            raw.settimeout(live())
            raw = context.wrap_socket(raw, server_hostname=HOST)
            connection = http.client.HTTPConnection(HOST, 443, timeout=live())
            connection.sock = raw
            secured = raw
            def abort():
                try:
                    secured.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                secured.close()
            timer = threading.Timer(live(), abort)
            timer.daemon = True
            timer.start()
            live()
            connection.request('POST', path, body=payload, headers={'Host': HOST,
                'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json',
                'Accept': 'application/json', 'Accept-Encoding': 'identity', 'Connection': 'close'})
            response = connection.getresponse()
            # No retries/redirects; do not read or expose credential-bearing errors.
            if response.status != 200 or response.getheader('Content-Encoding', 'identity').lower() != 'identity':
                raise ProviderFailed('Provider HTTPS response rejected')
            lengths = [v for k, v in response.getheaders() if k.lower() == 'content-length']
            transfer = response.getheader('Transfer-Encoding')
            if (len(lengths) > 1 or transfer is not None and (transfer.lower() != 'chunked' or lengths)
                    or lengths and (not lengths[0].isdigit() or int(lengths[0]) > max_bytes)):
                raise ProviderFailed('Provider response framing rejected')
            body = bytearray()
            while True:
                # A stop after receiving a full response must not hide known cost.
                # During an unfinished response, cancellation keeps the uncertain hold.
                raw.settimeout(live())
                chunk = response.read1(min(4096, max_bytes + 1 - len(body)))
                if not chunk:
                    if response.length not in {None, 0}:
                        raise ProviderFailed('Provider response truncated')
                    break
                body.extend(chunk)
                if len(body) > max_bytes:
                    raise ProviderFailed('Provider response byte limit exceeded')
                if response.length == 0:
                    break
            if time.monotonic() >= deadline:
                raise ProviderFailed('Provider request deadline exceeded')
            return bytes(body)
        except (OSError, http.client.HTTPException, ResolutionFailed):
            raise ProviderFailed('Provider HTTPS request failed') from None
        finally:
            if timer is not None:
                timer.cancel()
                timer.join()
            if response is not None:
                response.close()
            if connection is not None:
                connection.close()
            if raw is not None:
                raw.close()


def encode_count_request(payload):
    value = json.loads(payload, object_pairs_hook=_no_duplicate_keys)
    # The input-token endpoint accepts the token-bearing request fields but not
    # the Responses generation-only Daybreak selector.
    counted = {key: value[key] for key in (
        'model', 'instructions', 'input', 'tools', 'tool_choice', 'truncation')}
    return json.dumps(counted, ensure_ascii=True, allow_nan=False, separators=(',', ':')).encode()


def decode_input_count(body):
    try:
        if not isinstance(body, bytes) or len(body) > 4096:
            raise ValueError()
        value = json.loads(body, object_pairs_hook=_no_duplicate_keys,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        if (not isinstance(value, dict) or set(value) != {'object', 'input_tokens'}
                or value['object'] != 'response.input_tokens' or type(value['input_tokens']) is not int
                or not 1 <= value['input_tokens'] <= 1000000):
            raise ValueError()
        return value['input_tokens']
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise ProviderFailed('Provider exact input count unavailable') from None


class CountedResponsesProvider(ResponsesProvider):
    """Exact remote count then generation, with two durable once-only phases."""
    requires_remote_count = True

    def __init__(self, model, *, key_path, expected_key_sha256=None,
                 cyber_access_program=None):
        self.model_id = model
        self._key_path = Path(key_path)
        if expected_key_sha256 is not None and not re.fullmatch('[0-9a-f]{64}', expected_key_sha256):
            raise ValueError('Invalid private credential fingerprint')
        self._expected_key_sha256 = expected_key_sha256
        self._cyber_access_program = _cyber_access_program(model, cyber_access_program)

    def complete(self, request, *, checkpoint, before_network_attempt, record_input_count):
        if not all(callable(callback) for callback in (checkpoint, before_network_attempt, record_input_count)):
            raise ValueError('Live funded phase and count-recording gates required')
        deadline = time.monotonic() + request.timeout_seconds
        def live():
            checkpoint()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ProviderFailed('Combined provider deadline exceeded')
            return remaining
        live()
        payload = encode_request(self.model_id, request,
            cyber_access_program=self._cyber_access_program)
        key = load_private_key(self._key_path)
        if self._expected_key_sha256 is not None and not hmac.compare_digest(
                hashlib.sha256(key.encode()).hexdigest(), self._expected_key_sha256):
            raise ProviderFailed('Provider credential changed; reviewed restart required')
        before_network_attempt('input_token_count')
        count_body = self._post(encode_count_request(payload), key, live, live(), path=COUNT_PATH)
        count = decode_input_count(count_body)
        record_input_count(count, hashlib.sha256(count_body).hexdigest())
        if count > request.max_input_tokens:
            raise ProviderFailed('Exact provider input count exceeds approved limit')
        live()
        before_network_attempt('generation')
        body = self._post(payload, key, live, live())
        # The funding wrapper records known usage before final permission checks.
        return decode_response(body, self.model_id, request,
            cyber_access_program=self._cyber_access_program)
