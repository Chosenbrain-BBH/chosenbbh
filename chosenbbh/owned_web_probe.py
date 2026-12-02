"""Finite, same-origin checks for an explicitly owned disposable web target."""

from __future__ import annotations

from html.parser import HTMLParser
import json
import re
import unicodedata
from urllib.error import URLError
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit
from .bounded_http import request as bounded_request


MAX_DISCOVERED_LINKS = 20
MAX_QUERY_FIELDS = 8


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.urls = []

    def handle_starttag(self, tag, attrs):
        if tag in {"a", "form"} and len(self.urls) < MAX_DISCOVERED_LINKS:
            values = dict(attrs)
            value = values.get("href" if tag == "a" else "action")
            if value:
                self.urls.append(value)


REQUEST_DEADLINE_SECONDS = 5


def _query_pairs(query):
    try:
        pairs = parse_qsl(query, keep_blank_values=True,
                          max_num_fields=MAX_QUERY_FIELDS)
        if any(any(ord(character) < 32
                   or 0x7f <= ord(character) <= 0x9f
                   or unicodedata.category(character) == "Cf"
                   for character in key) for key, _ in pairs):
            return None
        return pairs
    except ValueError:
        return None


def scan(origin: str, *, allowed_origin: str, max_requests: int = 40,
         authorization_check=None) -> dict:
    """Inspect only the exact owner-provided origin; return suspected signals."""
    parsed = urlsplit(origin)
    if (origin != allowed_origin or parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.path not in {"", "/"} or parsed.query or parsed.fragment
            or not 1 <= max_requests <= 100):
        raise ValueError("Exact HTTP fixture origin and finite request budget required")
    root = f"{parsed.scheme}://{parsed.netloc}"
    observations = []
    findings = []
    count = 0

    def fetch(url, *, purpose="probe"):
        nonlocal count
        target = urlsplit(urljoin(root + "/", url))
        if target.scheme != parsed.scheme or target.netloc != parsed.netloc:
            return None
        if count >= max_requests:
            return None
        pairs = _query_pairs(target.query)
        if pairs is None:
            return None
        count += 1
        try:
            status, headers, body = bounded_request(urlunsplit(target),
                user_agent="ChosenBBH-OwnedFixture/1",
                deadline_seconds=REQUEST_DEADLINE_SECONDS,
                authorization_check=authorization_check)
        except PermissionError:
            raise
        except (URLError, TimeoutError, OSError) as exc:
            observations.append({"path": target.path, "error": type(exc).__name__})
            return None
        content_type = headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        item = {"path": target.path, "status": status, "bytes": min(len(body), 65536),
                "content_type": content_type, "purpose": purpose,
                "query_parameters": sorted({key for key, _ in pairs})}
        observations.append(item)
        return status, headers, body[:65536]

    service = {
        "transport": "tcp",
        "application_protocol": parsed.scheme.lower(),
        "host": parsed.hostname.lower(),
        "port": parsed.port or (443 if parsed.scheme.lower() == "https" else 80),
        "reachable": False,
        "http_status": None,
    }
    homepage = fetch("/", purpose="discovery")
    if homepage is None:
        return {"profile": "owned-web-probe-v1", "origin": origin,
                "requests": count, "service": service, "assets": [],
                "api_endpoints": [], "observations": observations,
                "findings": findings}
    service.update(reachable=True, http_status=homepage[0])
    links = _Links()
    links.feed(homepage[2].decode("utf-8", "replace"))
    seen = set()
    for link in links.urls:
        if count >= max_requests:
            break
        target = urlsplit(urljoin(root + "/", link))
        if target.scheme != parsed.scheme or target.netloc != parsed.netloc:
            continue
        pairs = _query_pairs(target.query)
        if pairs is None:
            continue
        url = urlunsplit(target)
        if url in seen:
            continue
        seen.add(url)
        baseline = fetch(url, purpose="discovery")
        if baseline is None:
            continue
        body_text = baseline[2].decode("utf-8", "replace")
        if ("application/json" in baseline[1].get("Content-Type", "")
                and re.search(r'"(?:debug|internal_[^" ]+)"\s*:', body_text, re.I)):
            findings.append({"kind": "possible_information_disclosure", "path": target.path,
                             "evidence": "Public JSON includes debug or internal fields", "status": "suspected"})
        for key, value in pairs:
            if count >= max_requests:
                break
            def changed(replacement):
                changed_pairs = [(k, replacement if k == key else v)
                                 for k, v in pairs]
                return urlunsplit((target.scheme, target.netloc, target.path,
                                   urlencode(changed_pairs), ""))

            marker = "cbbh_probe_8f7d"
            reflected = fetch(changed(f"<b>{marker}</b>"))
            if reflected and f"<b>{marker}</b>".encode() in reflected[2]:
                findings.append({"kind": "possible_reflected_html_injection", "path": target.path,
                                 "parameter": key, "evidence": "Unescaped probe reflected in response",
                                 "status": "suspected"})
            quoted = fetch(changed(value + "'"))
            if quoted and baseline[0] < 500 <= quoted[0]:
                findings.append({"kind": "possible_query_error", "path": target.path,
                                 "parameter": key, "evidence": "Quoted input changed response to server error",
                                 "status": "suspected"})
            if value.isdigit():
                alternate = fetch(changed(str(int(value) + 1)))
                if (alternate and baseline[0] == alternate[0] == 200
                        and alternate[2] != baseline[2]
                        and b"@" in alternate[2] and b"@" in baseline[2]):
                    findings.append({"kind": "possible_access_control_gap", "path": target.path,
                                     "parameter": key,
                                     "evidence": "Different account-like data returned without credentials",
                                     "status": "suspected"})
            if key.lower() in {"file", "path", "name", "download"}:
                traversal = fetch(changed("../../etc/passwd"))
                if traversal and traversal[0] == 200 and b"root:" in traversal[2]:
                    findings.append({"kind": "possible_path_traversal", "path": target.path,
                                     "parameter": key,
                                     "evidence": "Parent-directory probe returned system account format",
                                     "status": "suspected"})
    inventory = []
    seen_inventory = set()
    for item in observations:
        if item.get("purpose") != "discovery" or "status" not in item:
            continue
        key = (item["path"], tuple(item.get("query_parameters", [])),
               item.get("content_type", ""))
        if key in seen_inventory:
            continue
        seen_inventory.add(key)
        inventory.append({name: item[name] for name in (
            "path", "status", "bytes", "content_type", "query_parameters")})
    api_endpoints = [item for item in inventory
                     if item["content_type"] == "application/json"
                     or item["content_type"].endswith("+json")]
    return {"profile": "owned-web-probe-v1", "origin": origin,
            "requests": count, "budget": max_requests,
            "service": service,
            "observations": observations, "assets": inventory,
            "api_endpoints": api_endpoints, "findings": findings}


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("origin")
    parser.add_argument("--allowed-origin", required=True)
    parser.add_argument("--max-requests", type=int, default=40)
    args = parser.parse_args()
    print(json.dumps(scan(args.origin, allowed_origin=args.allowed_origin,
                          max_requests=args.max_requests), indent=2))


if __name__ == "__main__":
    main()
