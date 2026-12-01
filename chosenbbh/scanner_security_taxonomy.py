"""Deterministic mapping from explicit program topics to scanner categories.

This taxonomy is a routing aid, not a vulnerability verdict or permission.
Unknown wording deliberately maps to no category so a tool is never selected
by a speculative semantic guess.
"""

from __future__ import annotations

import re


CATEGORIES = frozenset({
    "access_control", "authentication", "client_side_auth", "content_discovery",
    "csrf", "dependency", "injection", "misconfiguration", "network_exposure",
    "path_traversal", "public_exposure", "rce", "secret_exposure",
    "smart_contract", "sql_injection", "ssrf", "web_general", "xss",
})

_RULES = (
    ("sql_injection", re.compile(r"\b(?:sql|database)\s*(?:injection|inject)\b|\bsqli\b")),
    ("xss", re.compile(r"\b(?:xss|cross[ -]site scripting)\b")),
    ("csrf", re.compile(r"\b(?:csrf|cross[ -]site request forgery)\b")),
    ("ssrf", re.compile(r"\b(?:ssrf|server[ -]side request forgery)\b")),
    ("rce", re.compile(r"\b(?:rce|remote code execution|arbitrary code execution)\b")),
    ("path_traversal", re.compile(r"\b(?:path traversal|directory traversal|local file inclusion|\blfi\b)\b")),
    ("access_control", re.compile(r"\b(?:idor|bola|bfla|broken access control|access control|authorization bypass|privilege escalation)\b")),
    ("client_side_auth", re.compile(r"\b(?:client[ -]side auth(?:entication)?|browser[ -]side auth(?:entication)?|front[ -]end auth(?:entication)?|hardcoded login)\b")),
    ("authentication", re.compile(r"\b(?:authentication bypass|broken authentication|session fixation|password reset)\b")),
    ("secret_exposure", re.compile(r"\b(?:secret exposure|exposed secrets?|leaked credentials?|api keys?|hardcoded credentials?)\b")),
    ("dependency", re.compile(r"\b(?:dependency|supply[ -]chain|vulnerable package|outdated component)\b")),
    ("misconfiguration", re.compile(r"\b(?:misconfiguration|security headers?|tls configuration|insecure configuration)\b")),
    ("network_exposure", re.compile(r"\b(?:open ports?|network exposure|service exposure)\b")),
    ("smart_contract", re.compile(r"\b(?:smart contract|solidity|reentrancy|defi)\b")),
    ("content_discovery", re.compile(r"\b(?:content discovery|hidden (?:files?|directories)|directory listing)\b")),
    ("public_exposure", re.compile(r"\b(?:public exposure|exposed (?:files?|backup|admin|debug)|publicly accessible)\b")),
    ("web_general", re.compile(r"\b(?:web security|web vulnerabilities|general web testing)\b")),
    ("injection", re.compile(r"\b(?:injection|command injection|template injection|ldap injection)\b")),
)


def classify_policy_topic(topic: object) -> frozenset[str]:
    """Return only explicit, recognized categories for one policy phrase."""
    if type(topic) is not str or not topic or len(topic) > 512:
        return frozenset()
    normalized = " ".join(topic.casefold().replace("_", " ").split())
    return frozenset(category for category, pattern in _RULES
                     if pattern.search(normalized))
