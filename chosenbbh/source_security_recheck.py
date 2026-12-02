"""Independent rerun of saved source-security candidate signals."""

import hmac
from pathlib import Path

from .source_security_scan import scan


def recheck(research_root: Path, relative_path: str, original: dict,
            authorization_check=None, *, manifest_key: str) -> dict:
    if (type(original) is not dict
            or original.get("profile") != "offline_source_security_v1"
            or type(original.get("findings")) is not list):
        raise ValueError("A completed source-security result is required")
    original_manifest = original.get("source_manifest_hmac_sha256")
    legacy_manifest = original.get("source_manifest_sha256")
    if type(original_manifest) is not str and type(legacy_manifest) is not str:
        raise ValueError("A completed source-security result is required")
    current = scan(research_root, relative_path, authorization_check,
                   manifest_key=manifest_key)
    current_manifest = current["source_manifest_hmac_sha256"]
    same_source = (type(original_manifest) is str
                   and hmac.compare_digest(current_manifest, original_manifest))
    current_ids = {item.get("id") for item in current["findings"]
                   if isinstance(item, dict) and type(item.get("id")) is str}
    observations = []
    for item in original["findings"]:
        if not isinstance(item, dict) or type(item.get("id")) is not str:
            continue
        observations.append({
            "finding_id": item["id"], "rule_id": item.get("rule_id"),
            "path": item.get("path"), "line": item.get("line"),
            "state": ("source_changed_unverified" if not same_source
                      else "reproduced_signal" if item["id"] in current_ids
                      else "not_reproduced"),
        })
    return {
        "profile": "offline_source_security_recheck_v1",
        "original_source_manifest_hmac_sha256": original_manifest,
        "current_source_manifest_hmac_sha256": current_manifest,
        "source_changed": not same_source,
        "source_comparison_available": type(original_manifest) is str,
        "observations": observations,
        "tools": current["tools"],
        "independent_worker_execution_performed": True,
        "validation_performed": False,
        "submission_authorized": False,
    }
