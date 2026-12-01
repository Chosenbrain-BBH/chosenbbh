"""Optional protected phone-review configuration; reads never grant or dispatch.

The server snapshots this operator file at startup. Expiry, credentials, retained
scope and evidence are still checked independently at preview/approval/dispatch.
"""
import json
from pathlib import Path
import unicodedata
import uuid

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from .accounts import AccessDenied
from .database import discovery_credential_owners
from .discovery_access import _key, _now_ms
from .hackerone_discovery import _handle
from .hackerone_reports import report_id
from .hackerone_transport import DiscoveryTransportFailed
from .migrations import require_current
from .openai_provider import read_private_file
from .reasoning import _no_duplicate_keys
from .report_checkpoint import DeliveryConfiguration
from .report_delivery import ReportDelivery
from .report_delivery_scope import require_inventory

SETTING = 'CHOSENBBH_REPORT_DELIVERY_CONFIG_FILE'
VERSION = 'phone-report-delivery-configuration-v1'
OWNER_FIELDS = {'credential_path', 'credential_sha256',
    'credential_identifier_sha256', 'expected_reporter', 'programs'}
PROGRAM_FIELDS = {'team_handle', 'platform_program_id', 'structured_scope_id',
    'weakness_id', 'scope_asset', 'policy_reference',
    'program_api_submission_permitted', 'expires_at', 'daily_submission_limit'}


def _require(value):
    if value is not True:
        raise ValueError()


def _text(value, limit):
    _require(type(value) is str and 1 <= len(value) <= limit and bool(value.strip())
        and not any(unicodedata.category(c).startswith('C') for c in value))


def load(engine, path):
    """Validate exact current owner/program bindings in one readonly snapshot."""
    try:
        _require(type(path) is str and 1 <= len(path) <= 4096)
        value = json.loads(read_private_file(Path(path), 65536),
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        _require(type(value) is dict and set(value) == {'version', 'activation_approved', 'bindings'}
            and value['version'] == VERSION and value['activation_approved'] is True
            and type(value['bindings']) is dict and 1 <= len(value['bindings']) <= 16)
        bindings = value['bindings']
        for owner, row in bindings.items():
            _require(type(owner) is str and str(uuid.UUID(owner)) == owner)
            _require(type(row) is dict and set(row) == OWNER_FIELDS
                and type(row['credential_path']) is str
                and 1 <= len(row['credential_path']) <= 4096)
            _handle(row['expected_reporter'])
            programs = row['programs']
            _require(type(programs) is dict and 1 <= len(programs) <= 20)
            for program, selected in programs.items():
                report_id(program)
                _require(type(selected) is dict and set(selected) == PROGRAM_FIELDS
                    and selected['platform_program_id'] == program
                    and selected['program_api_submission_permitted'] is True)
                _require(_handle(selected['team_handle']) == selected['team_handle'].lower())
                for number in ('structured_scope_id', 'weakness_id'):
                    item = selected[number]
                    _require(number == 'weakness_id' and item is None
                        or type(item) is int and 1 <= item < 2**63)
                _text(selected['scope_asset'], 2000)
                _text(selected['policy_reference'], 200); _key(selected['policy_reference'])
                _require(type(selected['expires_at']) is int
                    and type(selected['daily_submission_limit']) is int
                    and 1 <= selected['daily_submission_limit'] <= 10)
                # Production configuration cannot opt into the test-engine bypass.
                selected['controlled_fixture_rules'] = None
        configuration = DeliveryConfiguration(bindings)
        require_current(engine)
        with engine.connect() as conn:
            if conn.dialect.name == 'postgresql':
                conn.exec_driver_sql('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
            now = _now_ms(conn) // 1000
            delivery = ReportDelivery(engine)
            for owner, row in bindings.items():
                actor = {'id': owner, 'role': 'owner'}
                delivery._owner(conn, actor)  # Active identity; pauses still hold only dispatch.
                for program in row['programs']:
                    current = configuration.current(owner, program)
                    _require(now < current['expires_at'] <= now + 86400)
                    registered = conn.execute(select(discovery_credential_owners.c.owner_id).where(
                        discovery_credential_owners.c.identifier_sha256 ==
                        current['credential_identifier_sha256'])).scalar_one_or_none()
                    _require(registered == owner)
                    require_inventory(conn, engine, actor,
                        {'program_id': program, 'asset': current['scope_asset']}, current)
        return configuration
    except (ValueError, TypeError, KeyError, AttributeError, UnicodeError,
            RecursionError, OSError, RuntimeError, AccessDenied,
            DiscoveryTransportFailed, SQLAlchemyError):
        raise ValueError('Private report review configuration unavailable') from None


def source_from_environment(engine, environment):
    path = environment.get(SETTING)
    return None if path is None else load(engine, path)
