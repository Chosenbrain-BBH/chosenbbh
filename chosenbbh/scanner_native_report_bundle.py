"""Bounded, source-bound bundle of native source-suite tool reports.

The bundle is emitted only when a trusted caller explicitly requests a
verifier handoff. It contains scanner output and can include sensitive source
context, so callers must encrypt it before retaining or transferring it.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import PurePosixPath


PROFILE = "chosenbbh_source_native_report_bundle_v1"
TOOL_ORDER = {"semgrep": 0, "gitleaks": 1, "trivy": 2, "checkov": 3}
MAX_BUNDLE_BYTES = 8 * 1024 * 1024
MAX_REPORTS = 400
MAX_REPORT_BYTES = 4 * 1024 * 1024
_SHA = re.compile(r"[0-9a-f]{64}\Z")


class NativeReportBundleDenied(ValueError):
    """A native report bundle is malformed, oversized, or not source-bound."""


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise NativeReportBundleDenied("Canonical native report bundle required") from exc


def _source_key(tool: str, key: str) -> bool:
    if type(key) is not str or not 1 <= len(key) <= 512 or "\x00" in key:
        return False
    if tool == "semgrep":
        return key == "source"
    if tool == "trivy":
        return key == "manifests"
    path = PurePosixPath(key)
    return (not path.is_absolute() and ".." not in path.parts
            and "\\" not in key
            and path.as_posix() == key and key not in {"", "."})


def encode_source_suite_native_report_bundle(
    source_sha256: str, reports: list[tuple[str, str, bytes]],
) -> bytes:
    """Encode ordered tool outputs without placing them in the public receipt."""
    if (type(source_sha256) is not str or _SHA.fullmatch(source_sha256) is None
            or type(reports) is not list or len(reports) > MAX_REPORTS):
        raise NativeReportBundleDenied("Exact source and bounded tool reports required")
    entries, last_order, seen, total = [], -1, set(), 0
    for row in reports:
        if type(row) is not tuple or len(row) != 3:
            raise NativeReportBundleDenied("Typed native report entry required")
        tool, input_key, raw = row
        order = TOOL_ORDER.get(tool) if type(tool) is str else None
        if (order is None or order < last_order or not _source_key(tool, input_key)
                or (tool, input_key) in seen or type(raw) is not bytes
                or not 1 <= len(raw) <= MAX_REPORT_BYTES):
            raise NativeReportBundleDenied("Native report order, input, or size invalid")
        last_order = order
        seen.add((tool, input_key))
        total += len(raw)
        if total > MAX_BUNDLE_BYTES:
            raise NativeReportBundleDenied("Native source reports exceed aggregate bound")
        entries.append({"tool": tool, "input_key": input_key,
                        "report_sha256": hashlib.sha256(raw).hexdigest(),
                        "report_bytes": len(raw),
                        "report_base64": base64.b64encode(raw).decode("ascii")})
    if not entries:
        raise NativeReportBundleDenied("At least one native report is required")
    payload = _canonical({"profile": PROFILE, "source_sha256": source_sha256,
                          "reports": entries})
    if len(payload) > MAX_BUNDLE_BYTES:
        raise NativeReportBundleDenied("Encoded native report bundle exceeds bound")
    return payload


def validate_source_suite_native_report_bundle(
    payload: bytes, *, source_sha256: str,
    expected_report_hashes: dict[tuple[str, str], str],
) -> tuple[tuple[str, str, bytes], ...]:
    """Decode after private decryption and bind every raw report to its receipt."""
    if (type(payload) is not bytes or not 1 <= len(payload) <= MAX_BUNDLE_BYTES
            or type(source_sha256) is not str or _SHA.fullmatch(source_sha256) is None
            or type(expected_report_hashes) is not dict
            or len(expected_report_hashes) > MAX_REPORTS):
        raise NativeReportBundleDenied("Bounded native report and receipt map required")
    try:
        value = json.loads(payload.decode("ascii"), object_pairs_hook=_unique,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise NativeReportBundleDenied("Native report bundle JSON is invalid") from exc
    if (type(value) is not dict or set(value) != {"profile", "source_sha256", "reports"}
            or value["profile"] != PROFILE or value["source_sha256"] != source_sha256
            or type(value["reports"]) is not list
            or not 1 <= len(value["reports"]) <= MAX_REPORTS
            or _canonical(value) != payload):
        raise NativeReportBundleDenied("Native report bundle identity differs")
    decoded, last_order, seen, total = [], -1, set(), 0
    for entry in value["reports"]:
        if (type(entry) is not dict or set(entry) != {
                "tool", "input_key", "report_sha256", "report_bytes", "report_base64"}):
            raise NativeReportBundleDenied("Native report entry shape differs")
        tool, input_key = entry["tool"], entry["input_key"]
        order = TOOL_ORDER.get(tool) if type(tool) is str else None
        key = (tool, input_key)
        if (order is None or order < last_order or not _source_key(tool, input_key)
                or key in seen or key not in expected_report_hashes):
            raise NativeReportBundleDenied("Native report escaped expected tool inputs")
        last_order = order
        seen.add(key)
        if (type(entry["report_sha256"]) is not str
                or _SHA.fullmatch(entry["report_sha256"]) is None
                or type(entry["report_bytes"]) is not int
                or not 1 <= entry["report_bytes"] <= MAX_REPORT_BYTES
                or type(entry["report_base64"]) is not str):
            raise NativeReportBundleDenied("Native report metadata is invalid")
        try:
            raw = base64.b64decode(entry["report_base64"], validate=True)
        except (ValueError, TypeError) as exc:
            raise NativeReportBundleDenied("Native report encoding is invalid") from exc
        digest = hashlib.sha256(raw).hexdigest()
        if (len(raw) != entry["report_bytes"] or digest != entry["report_sha256"]
                or digest != expected_report_hashes[key]):
            raise NativeReportBundleDenied("Native report bytes differ from scanner receipt")
        total += len(raw)
        if total > MAX_BUNDLE_BYTES:
            raise NativeReportBundleDenied("Native reports exceed aggregate bound")
        decoded.append((tool, input_key, raw))
    if seen != set(expected_report_hashes):
        raise NativeReportBundleDenied("Native report bundle is incomplete")
    return tuple(decoded)


def validate_source_suite_native_report_bundle_against_receipt(
    payload: bytes, receipt: dict,
) -> tuple[tuple[str, str, bytes], ...]:
    """Bind decrypted native reports to the receipt saved by ``ScannerQueue``.

    The public queue receipt stores aggregate per-tool hashes rather than
    private report paths. Recompute those aggregates from the bundle and
    compare them with that receipt before exposing native bytes to a verifier.
    """
    if (type(receipt) is not dict
            or receipt.get("profile") != "offline_source_suite_v2"
            or receipt.get("tool") != "source_suite"
            or receipt.get("tool_version") != "2"
            or type(receipt.get("source_sha256")) is not str
            or _SHA.fullmatch(receipt["source_sha256"]) is None
            or type(receipt.get("policy_sha256")) is not str
            or _SHA.fullmatch(receipt["policy_sha256"]) is None
            or type(receipt.get("report_sha256")) is not str
            or _SHA.fullmatch(receipt["report_sha256"]) is None
            or type(receipt.get("tool_reports")) is not list
            or len(receipt["tool_reports"]) != len(TOOL_ORDER)
            or type(receipt.get("observations")) is not list
            or type(receipt.get("suspected_count")) is not int
            or receipt["suspected_count"] != len(receipt["observations"])
            or type(receipt.get("expires_at")) is not int):
        raise NativeReportBundleDenied("Exact saved source-suite receipt required")
    if any(receipt.get(key) is not False for key in (
            "validation_performed", "report_eligible", "submission_authorized",
            "live_target_scanned")):
        raise NativeReportBundleDenied("Scanner receipt must remain unverified")

    # Validate the bundle's own canonical encoding and each report digest first.
    try:
        value = json.loads(payload.decode("ascii"), object_pairs_hook=_unique,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        entries = value["reports"]
        expected = {(entry["tool"], entry["input_key"]): entry["report_sha256"]
                    for entry in entries}
    except (AttributeError, KeyError, TypeError, UnicodeError, ValueError) as exc:
        raise NativeReportBundleDenied("Native report inventory is invalid") from exc
    decoded = validate_source_suite_native_report_bundle(
        payload, source_sha256=receipt["source_sha256"],
        expected_report_hashes=expected)

    rows = receipt["tool_reports"]
    expected_tools = ("semgrep", "gitleaks", "trivy", "checkov")
    observation_kinds = {
        "semgrep": "code_review_prompt",
        "gitleaks": "suspected_secret_candidate",
        "trivy": "unverified_dependency_advisory",
        "checkov": "suspected_iac_configuration",
    }
    report_keys = {"tool", "status", "input_sha256", "native_report_sha256",
                   "suspected_count", "observation_ids", "validation_performed",
                   "report_eligible", "submission_authorized", "report_id"}
    if any(type(row) is not dict or set(row) != report_keys
           or row.get("tool") != tool
           for row, tool in zip(rows, expected_tools)):
        raise NativeReportBundleDenied("Ordered per-tool receipt required")
    for row in rows:
        if (type(row.get("status")) is not str
                or row["status"] not in {"complete", "not_applicable"}
                or type(row.get("native_report_sha256")) not in (str, type(None))
                or type(row.get("suspected_count")) is not int
                or row["suspected_count"] < 0
                or type(row.get("observation_ids")) is not list
                or len(row["observation_ids"]) != row["suspected_count"]
                or any(type(item) is not str or _SHA.fullmatch(item) is None
                       for item in row["observation_ids"])
                or len(set(row["observation_ids"])) != len(row["observation_ids"])
                or type(row.get("report_id")) is not str
                or _SHA.fullmatch(row["report_id"]) is None
                or row.get("input_sha256") is not None
                   and (type(row["input_sha256"]) is not str
                        or _SHA.fullmatch(row["input_sha256"]) is None)
                or any(row.get(key) is not False for key in (
                    "validation_performed", "report_eligible",
                    "submission_authorized"))):
            raise NativeReportBundleDenied("Unverified per-tool receipt required")
    all_observation_ids = []
    for row in rows:
        expected_ids = []
        for observation in receipt["observations"]:
            if (type(observation) is not dict
                    or type(observation.get("kind")) is not str
                    or type(observation.get("observation_id")) is not str
                    or _SHA.fullmatch(observation["observation_id"]) is None):
                raise NativeReportBundleDenied("Saved scanner observations are invalid")
            if observation["kind"] == observation_kinds[row["tool"]]:
                expected_ids.append(observation["observation_id"])
        if row["observation_ids"] != expected_ids:
            raise NativeReportBundleDenied(
                "Per-tool observations differ from saved scanner receipt")
        all_observation_ids.extend(row["observation_ids"])
    if (len(set(all_observation_ids)) != len(all_observation_ids)
            or len(all_observation_ids) != receipt["suspected_count"]):
        raise NativeReportBundleDenied("Saved observation inventory differs")

    by_tool: dict[str, dict[str, str]] = {name: {} for name in expected_tools}
    for tool, input_key, raw in decoded:
        by_tool[tool][input_key] = hashlib.sha256(raw).hexdigest()
    from .tool_adapters.code_binary import manifest_sha256

    aggregates = {
        "semgrep": by_tool["semgrep"].get("source"),
        "gitleaks": manifest_sha256(by_tool["gitleaks"]),
        "trivy": by_tool["trivy"].get("manifests"),
        "checkov": (hashlib.sha256(_canonical(by_tool["checkov"])).hexdigest()
                    if by_tool["checkov"] else None),
    }
    for row in rows:
        tool = row["tool"]
        aggregate = aggregates[tool]
        if row["status"] == "complete":
            if (aggregate is None or aggregate != row["native_report_sha256"]
                    or row["input_sha256"] is None):
                raise NativeReportBundleDenied(
                    "Native reports differ from the saved tool receipt")
        elif (by_tool[tool] or row["native_report_sha256"] is not None
              or row["suspected_count"] != 0 or row["observation_ids"]):
            raise NativeReportBundleDenied(
                "Non-applicable tool unexpectedly has native reports")
        if tool == "gitleaks" and row["status"] != "complete":
            raise NativeReportBundleDenied("Whole-source secret scan is required")
    combined = hashlib.sha256(_canonical({
        "semgrep": aggregates["semgrep"],
        "gitleaks": aggregates["gitleaks"],
        "trivy": aggregates["trivy"],
        "checkov": by_tool["checkov"],
    })).hexdigest()
    if combined != receipt["report_sha256"]:
        raise NativeReportBundleDenied("Native report bundle differs from saved receipt")
    return decoded


def _unique(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def expected_source_suite_report_hashes(result: dict) -> dict[tuple[str, str], str]:
    """Derive the exact raw-report inventory from the scanner's redacted receipt."""
    if type(result) is not dict or result.get("profile") != "offline_source_suite_v2":
        raise NativeReportBundleDenied("Exact source-suite receipt required")
    expected: dict[tuple[str, str], str] = {}
    semgrep = result.get("semgrep")
    if semgrep is not None:
        expected[("semgrep", "source")] = semgrep["report_sha256"]
    secrets = result.get("secrets")
    if type(secrets) is not dict or type(secrets.get("report_manifest")) is not dict:
        raise NativeReportBundleDenied("Whole-source secret report manifest required")
    for path, digest in secrets["report_manifest"].items():
        expected[("gitleaks", path)] = digest
    dependencies = result.get("dependencies")
    if dependencies is not None:
        expected[("trivy", "manifests")] = dependencies["report_sha256"]
    iac = result.get("iac")
    if iac is not None:
        rows = iac.get("analyzed_files")
        if type(rows) is not list:
            raise NativeReportBundleDenied("Checkov report inventory required")
        for row in rows:
            expected[("checkov", row["path"])] = row["report_sha256"]
    if len(expected) > MAX_REPORTS or not expected:
        raise NativeReportBundleDenied("Exact bounded native report inventory required")
    if any(type(digest) is not str or _SHA.fullmatch(digest) is None
           for digest in expected.values()):
        raise NativeReportBundleDenied("Exact scanner report hashes required")
    return expected
