"""Separate, finite reproduction of observations on the configured private fixture."""

from __future__ import annotations

import json
import time
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


REQUEST_DEADLINE_SECONDS = 5


def _read_bounded(response, deadline, limit=65536):
    body = bytearray()
    while len(body) <= limit:
        if time.monotonic() >= deadline:
            raise TimeoutError("Owned web response deadline exceeded")
        chunk = response.read1(min(8192, limit + 1 - len(body)))
        if time.monotonic() > deadline:
            raise TimeoutError("Owned web response deadline exceeded")
        if not chunk:
            break
        body.extend(chunk)
    return bytes(body)


_PARAMETER_CASES = {
    "possible_reflected_html_injection",
    "possible_query_error",
    "possible_access_control_gap",
    "possible_path_traversal",
}
_SUPPORTED_CASES = _PARAMETER_CASES | {"possible_information_disclosure"}


def recheck(origin: str, scan_result: dict, *, allowed_origin: str,
            authorization_check=None) -> dict:
    parsed = urlsplit(origin)
    if (origin != allowed_origin or parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment
            or type(scan_result) is not dict or scan_result.get("origin") != origin
            or type(scan_result.get("findings")) is not list
            or len(scan_result["findings"]) > 20):
        raise ValueError("Exact private fixture and saved scan required")
    opener = build_opener(_NoRedirect())
    count = 0

    def get(path, parameter=None, value=None):
        nonlocal count
        if authorization_check is not None and not authorization_check():
            raise PermissionError("Target authorization was revoked")
        if count >= 40:
            raise ValueError("Recheck request budget exhausted")
        count += 1
        target = origin + path
        if parameter is not None:
            target += "?" + urlencode({parameter: value})
        request = Request(target, headers={"User-Agent": "ChosenBBH-PrivateRecheck/1"})
        deadline = time.monotonic() + REQUEST_DEADLINE_SECONDS
        try:
            with opener.open(request, timeout=REQUEST_DEADLINE_SECONDS) as response:
                return (response.status, response.headers.get("Content-Type", ""),
                        _read_bounded(response, deadline))
        except HTTPError as error:
            return (error.code, error.headers.get("Content-Type", ""),
                    _read_bounded(error, deadline))

    service_response = get("/")
    service = {
        "transport": "tcp",
        "application_protocol": parsed.scheme.lower(),
        "host": parsed.hostname.lower(),
        "port": parsed.port or (443 if parsed.scheme.lower() == "https" else 80),
        "reachable": True,
        "http_status": service_response[0],
    }
    rows = []
    for finding in scan_result["findings"]:
        if type(finding) is not dict:
            raise ValueError("Malformed saved finding")
        kind = finding.get("kind")
        path = finding.get("path")
        key = finding.get("parameter")
        target = urlsplit(path) if type(path) is str else None
        valid_path = (target is not None and 1 <= len(path) <= 2048
            and path.startswith("/") and not target.scheme and not target.netloc
            and not target.query and not target.fragment)
        valid_parameter = (kind in _PARAMETER_CASES and type(key) is str
            and 1 <= len(key) <= 200 and not any(ord(char) < 32 for char in key))
        if (kind not in _SUPPORTED_CASES or not valid_path
                or (kind in _PARAMETER_CASES and not valid_parameter)
                or (kind == "possible_information_disclosure" and key is not None)
                or (kind == "possible_path_traversal"
                    and key.lower() not in {"file", "path", "name", "download"})):
            rows.append({"kind": kind, "path": path, "parameter": key,
                         "state": "unsupported"})
            continue
        reproduced = False
        if kind == "possible_reflected_html_injection":
            marker = "<b>cbbh_recheck_3a9f</b>"
            baseline = get(path, key, "ordinary")
            changed = get(path, key, marker)
            reproduced = (baseline[0] == changed[0] == 200
                and "text/html" in changed[1].lower()
                and marker.encode() not in baseline[2]
                and marker.encode() in changed[2])
        elif kind == "possible_query_error":
            baseline, changed = get(path, key, "1"), get(path, key, "1'")
            reproduced = baseline[0] == 200 and changed[0] >= 500
        elif kind == "possible_access_control_gap":
            first, second = get(path, key, "1"), get(path, key, "2")
            reproduced = (first[0] == second[0] == 200 and first[2] != second[2]
                and b"@" in first[2] and b"@" in second[2])
        elif kind == "possible_path_traversal":
            baseline = get(path, key, "guide.txt")
            changed = get(path, key, "../../etc/passwd")
            reproduced = baseline[0] == changed[0] == 200 and b"root:" in changed[2]
        else:
            response = get(path)
            try:
                data = json.loads(response[2])
            except (ValueError, UnicodeError):
                data = None
            reproduced = (response[0] == 200 and type(data) is dict
                and any(name == "debug" or name.startswith("internal_") for name in data))
        rows.append({"kind": kind, "path": path, "parameter": key,
            "state": "reproduced_signal" if reproduced else "not_reproduced"})
    return {"profile": "owned-web-recheck-v1", "origin": origin,
        "requests": count, "service": service, "observations": rows,
        "note": "Reproduced signals are not independently verified vulnerabilities"}
