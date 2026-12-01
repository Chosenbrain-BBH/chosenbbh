"""Fail-closed authorization decisions shared by research adapters."""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
from urllib.parse import urlsplit


class PolicyDenied(ValueError):
    pass


def canonical_origin(url: str) -> str:
    try:
        parsed = urlsplit(url)
        if parsed.scheme not in {"https", "http"} or not parsed.hostname:
            raise PolicyDenied("An HTTP(S) origin is required")
        if parsed.username or parsed.password or parsed.fragment:
            raise PolicyDenied("Credentials and fragments are forbidden")
        host = parsed.hostname.encode("idna").decode("ascii").lower()
        if host.endswith(".") or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789.-:" for c in host):
            raise PolicyDenied("Invalid host")
        port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
        if port < 1:
            raise PolicyDenied("Invalid port")
        rendered = f"[{host}]" if ":" in host else host
        return f"{parsed.scheme}://{rendered}:{port}"
    except (ValueError, UnicodeError) as exc:
        raise PolicyDenied(str(exc)) from exc


@dataclass(frozen=True)
class Authorization:
    owner_id: str
    program_id: str
    origins: frozenset[str]
    methods: frozenset[str]
    expires_at: datetime
    policy_reference: str
    approved: bool = False

    def require(self, *, owner_id: str, program_id: str, url: str,
                method: str, now: datetime | None = None) -> str:
        now = now or datetime.now(timezone.utc)
        if not self.approved or not self.policy_reference:
            raise PolicyDenied("Documented authorization has not been approved")
        if self.owner_id != owner_id or self.program_id != program_id:
            raise PolicyDenied("Authorization belongs to a different owner or program")
        if self.expires_at.tzinfo is None or now.tzinfo is None or now >= self.expires_at:
            raise PolicyDenied("Authorization is expired or has no timezone")
        if method not in self.methods:
            raise PolicyDenied("Research method is not permitted")
        origin = canonical_origin(url)
        if origin not in {canonical_origin(item) for item in self.origins}:
            raise PolicyDenied("Origin is outside authorized scope")
        return origin


def require_public_addresses(addresses: list[str]) -> tuple[str, ...]:
    """Validate all resolver answers; transport must connect to these pinned IPs.

    Re-resolving after this check or following unchecked redirects is forbidden.
    """
    if not addresses:
        raise PolicyDenied("DNS returned no addresses")
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if not ip.is_global or ip.is_multicast or ip.is_unspecified:
            raise PolicyDenied("Non-public destinations are forbidden")
    return tuple(addresses)
