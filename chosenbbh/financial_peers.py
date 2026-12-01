"""Read an owner-private financial profile without changing TLS validation."""
import json
from .openai_provider import read_private_file
from .hackerone_discovery import _pairs
from .financial_peer_profile import validate_peer_profile


def load_financial_peers(path):
    try:
        return validate_peer_profile(json.loads(read_private_file(path,2048), object_pairs_hook=_pairs))
    except Exception:
        raise ValueError('Private financial peer profile unavailable, expired or invalid') from None
