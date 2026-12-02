"""Evidence-bound reports for offline source-security jobs."""

from __future__ import annotations

import hashlib
import json


def _digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
        separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest()


def build(job: dict) -> dict:
    if (not isinstance(job, dict) or job.get("state") != "succeeded"
            or not isinstance(job.get("result"), dict)
            or job["result"].get("profile") != "offline_source_security_v1"
            or not isinstance(job["result"].get("findings"), list)
            or len(job["result"]["findings"]) > 2_000):
        raise ValueError("A completed source-security job is required")
    recheck = job.get("recheck")
    observations = {}
    if (isinstance(recheck, dict) and recheck.get("state") == "succeeded"
            and isinstance(recheck.get("result"), dict)
            and isinstance(recheck["result"].get("observations"), list)):
        observations = {item.get("finding_id"): item for item in
                        recheck["result"]["observations"]
                        if isinstance(item, dict)}
    findings = []
    for index, item in enumerate(job["result"]["findings"], 1):
        if not isinstance(item, dict):
            raise ValueError("Saved source finding is malformed")
        proof = observations.get(item.get("id"))
        findings.append({
            "number": index, "id": item.get("id"),
            "category": item.get("category"), "rule_id": item.get("rule_id"),
            "path": item.get("path"), "line": item.get("line"),
            "message": item.get("message"), "tool": item.get("tool"),
            "evidence_sha256": item.get("evidence_sha256"),
            "proof_state": (proof.get("state") if isinstance(proof, dict)
                            else "proof_not_completed"),
            "classification": "candidate_signal_not_verified_vulnerability",
        })
    return {
        "title": "ChosenBBH source security assessment",
        "job_id": job.get("id"), "project": job.get("label"),
        "source_folder": job.get("relative_path"),
        "scan_state": job.get("state"),
        "proof_state": (recheck.get("state") if isinstance(recheck, dict)
                        else "not_started"),
        "started_at": job.get("started_at"),
        "finished_at": job.get("finished_at"),
        "source_manifest_hmac_sha256": job["result"].get(
            "source_manifest_hmac_sha256"),
        "coverage": job["result"].get("coverage"),
        "tools": job["result"].get("tools"),
        "categories": job["result"].get("categories"),
        "finding_count": len(findings), "findings": findings,
        "scan_evidence_sha256": _digest(job["result"]),
        "proof_evidence_sha256": (_digest(recheck["result"])
            if isinstance(recheck, dict) and isinstance(recheck.get("result"), dict)
            else None),
        "limitations": [
            "Only supported text files inside the recorded server source folder were analyzed.",
            "Generated directories, links, binaries and oversized files are excluded and counted in coverage.",
            "Dependency checks currently detect unsafe pinning patterns; they do not claim a current advisory database match.",
            "A signal is marked reproduced only when the keyed source snapshot authenticator also matches.",
            "Scanner signals and reproduced patterns are not automatically verified vulnerabilities.",
            "This report does not authorize disclosure or submission.",
        ],
    }


def _cell(value) -> str:
    if value is None:
        return "—"
    return str(value).replace("|", "\\|").replace("\n", " ")


def markdown(report: dict) -> str:
    rows = ["| {} | {} | {} | {}:{} | {} |".format(
        item["number"], _cell(item["category"]), _cell(item["rule_id"]),
        _cell(item["path"]), _cell(item["line"]), _cell(item["proof_state"]))
        for item in report["findings"]]
    table = "\n".join(rows) if rows else "| — | No candidate signals recorded | — | — | — |"
    limitations = "\n".join("- " + item for item in report["limitations"])
    return """# {title}

## Assessment summary

- **Project:** {project}
- **Server source folder:** `{source_folder}`
- **Job:** `{job_id}`
- **Scan:** {scan_state}
- **Independent proof:** {proof_state}
- **Candidate signals:** {finding_count}
- **Source snapshot authenticator:** `{source_manifest_hmac_sha256}`

## Findings

| # | Category | Rule | Location | Independent rerun |
|---:|---|---|---|---|
{table}

## Evidence integrity

- Scan evidence SHA-256: `{scan_hash}`
- Proof evidence SHA-256: `{proof_hash}`

## Limitations

{limitations_text}
""".format(**report, table=table, scan_hash=report["scan_evidence_sha256"],
           proof_hash=report["proof_evidence_sha256"] or "not available",
           limitations_text=limitations)
