"""Explicitly configured engineering transport; never activated automatically.

Use only behind EngineeringGeneration's persisted consent and funding gates.
Operator-reviewed rates are estimates, not reconciled provider invoices. This
adapter never executes generated files or authorizes a production update.
"""
import json
import hashlib
import hmac
import re
import time
from pathlib import Path
from types import MappingProxyType
from .engineering import INSTRUCTION, VERSION, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES
from .engineering_generation import EngineeringModelRequest, EngineeringModelReply
from .improvements import digest
from .model_billing import rate, rated_cost
from .openai_provider import ResponsesProvider, ProviderFailed, load_private_key, decode_response
from .openai_provider import COUNT_PATH, encode_count_request, decode_input_count
from .reasoning import _no_duplicate_keys


class EngineeringResponsesProvider(ResponsesProvider):
    def __init__(self, model, *, key_path, input_token_upper_bound, pricing,
            max_input_tokens, max_output_tokens, expected_key_sha256, token_counter_reference,
            timeout_seconds=30):
        super().__init__(model, key_path=key_path, input_token_upper_bound=input_token_upper_bound)
        if not isinstance(model, str) or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,199}', model):
            raise ValueError('Explicit model identifier required')
        if (type(max_input_tokens) is not int or not 1 <= max_input_tokens <= 20000
                or type(max_output_tokens) is not int or not 1 <= max_output_tokens <= 8000):
            raise ValueError('Reviewed engineering token bounds required')
        expected = {'input_microunits_per_million', 'output_microunits_per_million',
            'fixed_microunits', 'pricing_reference'}
        if not isinstance(pricing, dict) or set(pricing) != expected:
            raise ValueError('Explicit reviewed engineering pricing required')
        for field in expected - {'pricing_reference'}:
            rate(pricing[field])
        if not isinstance(pricing['pricing_reference'], str) or not 1 <= len(pricing['pricing_reference'].strip()) <= 2000:
            raise ValueError('Reviewed pricing reference required')
        self.pricing = MappingProxyType(dict(pricing))
        self.max_input_tokens, self.max_output_tokens = max_input_tokens, max_output_tokens
        if type(timeout_seconds) is not int or not 30<=timeout_seconds<=120:
            raise ValueError('Reviewed bounded engineering deadline required')
        self.timeout_seconds=timeout_seconds
        if not isinstance(expected_key_sha256, str) or not re.fullmatch('[0-9a-f]{64}', expected_key_sha256):
            raise ValueError('Reviewed engineering credential commitment required')
        if not isinstance(token_counter_reference, str) or not 1 <= len(token_counter_reference.strip()) <= 2000:
            raise ValueError('Reviewed engineering token-counter reference required')
        self._expected_key_sha256 = expected_key_sha256
        self.token_counter_reference = token_counter_reference

    @property
    def approval_profile(self):
        return {'version': 'engineering-openai-responses-v1', 'model': self.model_id,
            'destination_origin': self.destination_origin, 'pricing': dict(self.pricing),
            'max_input_tokens': self.max_input_tokens, 'max_output_tokens': self.max_output_tokens,
            'max_input_bytes': MAX_REQUEST_BYTES, 'max_output_bytes': MAX_RESPONSE_BYTES,
            'instruction_sha256': digest({'instruction': INSTRUCTION}),
            'credential_sha256': self._expected_key_sha256,
            'token_counter_reference': self.token_counter_reference,
            'timeout_seconds': self.timeout_seconds, 'format': 'json_object', 'store': False,
            'tools': [], 'service_tier': 'default'}

    def encode(self, request):
        if (not isinstance(request, EngineeringModelRequest)
                or type(request.maximum_microunits) is not int or request.maximum_microunits < 1
                or type(request.timeout_seconds) is not int or request.timeout_seconds != self.timeout_seconds
                or type(request.max_input_bytes) is not int or request.max_input_bytes != MAX_REQUEST_BYTES
                or type(request.max_output_bytes) is not int or request.max_output_bytes != MAX_RESPONSE_BYTES
                or not isinstance(request.request_json, str)
                or len(request.request_json.encode('utf-8')) > MAX_REQUEST_BYTES):
            raise ValueError('Engineering request profile rejected')
        value = json.loads(request.request_json, object_pairs_hook=_no_duplicate_keys,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        if not isinstance(value, dict):
            raise ValueError('Engineering request object required')
        supplied = value.pop('request_sha256', None)
        if (supplied != request.request_sha256 or digest(value) != supplied
                or value.get('version') != VERSION or value.get('instruction') != INSTRUCTION):
            raise ValueError('Engineering request integrity rejected')
        if rated_cost(self.pricing, self.max_input_tokens, self.max_output_tokens) > request.maximum_microunits:
            raise ValueError('Reviewed engineering quote exceeds reserved maximum')
        payload = {'model': self.model_id, 'instructions': INSTRUCTION,
            'input': [{'role': 'user', 'content': [{'type': 'input_text', 'text': request.request_json}]}],
            'max_output_tokens': self.max_output_tokens, 'store': False, 'stream': False,
            'background': False, 'tools': [], 'tool_choice': 'none', 'truncation': 'disabled',
            'service_tier': 'default', 'text': {'format': {'type': 'json_object'}}}
        encoded = json.dumps(payload, ensure_ascii=True, allow_nan=False, separators=(',', ':')).encode()
        if len(encoded) > MAX_REQUEST_BYTES:
            raise ValueError('Engineering wire request exceeds reviewed byte limit')
        return encoded

    def complete(self, request, *, checkpoint):
        if not callable(checkpoint):
            raise ValueError('Live engineering checkpoint required')
        checkpoint()
        payload = self.encode(request)
        count = self._token_bound(self.model_id, payload)
        if type(count) is not int or not 1 <= count <= self.max_input_tokens:
            raise ValueError('Engineering input exceeds reviewed token bound')
        key = load_private_key(Path(self._key_path))
        if not hmac.compare_digest(hashlib.sha256(key.encode()).hexdigest(), self._expected_key_sha256):
            raise ProviderFailed('Engineering credential changed; reviewed restart required')
        checkpoint()
        body = self._post(payload, key, checkpoint, request.timeout_seconds)
        response = decode_response(body, self.model_id, request)
        # Return known usage before any final permission or draft-content check.
        # The generation wrapper retains charges even when publication is denied.
        return EngineeringModelReply(response.text,
            rated_cost(self.pricing, response.input_tokens, response.output_tokens), response.receipt_reference)


class EngineeringCountedResponsesProvider(EngineeringResponsesProvider):
    """Fixed exact-count transport with durable original-owner phase callbacks."""
    requires_remote_count = True
    counter_reference = 'openai-responses-input-tokens-v1'

    def __init__(self, model, **kwargs):
        # The inherited encoder and profile validation are shared, but this
        # transport never calls the local-counter callback.
        super().__init__(model, input_token_upper_bound=lambda *_: None,
            token_counter_reference=self.counter_reference, **kwargs)

    @property
    def approval_profile(self):
        return dict(super().approval_profile, version='engineering-openai-counted-responses-v1',
            input_count_path=COUNT_PATH, network_phases=['input_token_count', 'generation'],
            input_count_charge_verification='included_in_reviewed_fixed_quote_not_invoice_reconciled')

    def complete(self, request, *, checkpoint, before_network_attempt, record_input_count):
        if not all(callable(callback) for callback in (checkpoint, before_network_attempt, record_input_count)):
            raise ValueError('Durable engineering count and generation gates required')
        deadline = time.monotonic() + request.timeout_seconds
        def live():
            checkpoint()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ProviderFailed('Combined engineering provider deadline exceeded')
            return remaining
        live()
        payload = self.encode(request)
        key = load_private_key(Path(self._key_path))
        if not hmac.compare_digest(hashlib.sha256(key.encode()).hexdigest(), self._expected_key_sha256):
            raise ProviderFailed('Engineering credential changed; reviewed restart required')
        before_network_attempt('input_token_count')
        body = self._post(encode_count_request(payload), key, live, live(), path=COUNT_PATH)
        count = decode_input_count(body)
        record_input_count(count, hashlib.sha256(body).hexdigest())
        if count > self.max_input_tokens:
            raise ProviderFailed('Exact engineering input count exceeds approved limit')
        live()
        before_network_attempt('generation')
        body = self._post(payload, key, live, live())
        response = decode_response(body, self.model_id, request)
        return EngineeringModelReply(response.text,
            rated_cost(self.pricing, response.input_tokens, response.output_tokens), response.receipt_reference)
