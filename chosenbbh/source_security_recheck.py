"""Independent rerun of saved source-security candidate signals."""

from pathlib import Path

from .source_security_scan import scan


def recheck(research_root: Path, relative_path: str, original: dict,
            authorization_check=None) -> dict:
    if (type(original) is not dict
            or original.get("profile") != "offline_source_security_v1"
            or type(original.get("findings")) is not list
            or type(original.get("source_manifest_sha256")) is not str):
        raise ValueError("A completed source-security result is required")
    current = scan(research_root, relative_path, authorization_check)
    current_ids = {item.get("id") for item in current["findings"]
                   if isinstance(item, dict) and type(item.get("id")) is str}
    observations = []
    for item in original["findings"]:
        if not isinstance(item, dict) or type(item.get("id")) is not str:
            continue
        observations.append({
            "finding_id": item["id"], "rule_id": item.get("rule_id"),
            "path": item.get("path"), "line": item.get("line"),
            "state": ("reproduced_signal" if item["id"] in current_ids
                      else "not_reproduced"),
        })
    return {
        "profile": "offline_source_security_recheck_v1",
        "original_source_manifest_sha256": original["source_manifest_sha256"],
        "current_source_manifest_sha256": current["source_manifest_sha256"],
        "source_changed": (current["source_manifest_sha256"]
                           != original["source_manifest_sha256"]),
        "observations": observations,
        "tools": current["tools"],
        "independent_worker_execution_performed": True,
        "validation_performed": False,
        "submission_authorized": False,
    }
