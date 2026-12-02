"""Evidence-bound reports for completed owned-target web probes."""

from __future__ import annotations

import hashlib
import json
import unicodedata


def _digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
        separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest()


def build(job: dict) -> dict:
    if (not isinstance(job, dict) or job.get("state") != "succeeded"
            or not isinstance(job.get("result"), dict)
            or not isinstance(job["result"].get("findings"), list)
            or len(job["result"]["findings"]) > 20):
        raise ValueError("A completed owned-target scan is required")
    recheck = job.get("recheck")
    proof_rows = []
    if (isinstance(recheck, dict) and recheck.get("state") == "succeeded"
            and isinstance(recheck.get("result"), dict)
            and isinstance(recheck["result"].get("observations"), list)):
        proof_rows = recheck["result"]["observations"]
    findings = []
    for index, finding in enumerate(job["result"]["findings"]):
        if not isinstance(finding, dict):
            raise ValueError("Saved finding is malformed")
        proof = proof_rows[index] if index < len(proof_rows) else None
        findings.append({
            "number": index + 1,
            "kind": finding.get("kind", "unknown_signal"),
            "path": finding.get("path"),
            "parameter": finding.get("parameter"),
            "scanner_status": finding.get("status", "suspected"),
            "evidence": finding.get("evidence"),
            "proof_state": proof.get("state") if isinstance(proof, dict)
                           else "proof_not_completed",
            "classification": "candidate_signal_not_verified_vulnerability",
        })
    return {
        "title": "ChosenBBH owned-target security assessment",
        "job_id": job.get("id"),
        "origin": job.get("origin"),
        "scan_state": job.get("state"),
        "proof_state": recheck.get("state") if isinstance(recheck, dict)
                       else "not_started",
        "request_count": job["result"].get("requests"),
        "request_budget": job.get("request_budget"),
        "started_at": job.get("started_at"),
        "finished_at": job.get("finished_at"),
        "finding_count": len(findings),
        "asset_count": (len(job["result"].get("assets", []))
                        if isinstance(job["result"].get("assets"), list) else 0),
        "api_endpoint_count": (len(job["result"].get("api_endpoints", []))
                               if isinstance(job["result"].get("api_endpoints"), list) else 0),
        "service": (job["result"].get("service")
                    if isinstance(job["result"].get("service"), dict) else None),
        "proof_service": (recheck["result"].get("service")
                          if isinstance(recheck, dict)
                          and isinstance(recheck.get("result"), dict)
                          and isinstance(recheck["result"].get("service"), dict)
                          else None),
        "findings": findings,
        "scan_evidence_sha256": _digest(job["result"]),
        "proof_evidence_sha256": (_digest(recheck["result"])
                                  if proof_rows or (isinstance(recheck, dict)
                                  and isinstance(recheck.get("result"), dict)) else None),
        "limitations": [
            "The scan is bounded to the recorded exact origin and request budget.",
            "Scanner signals are candidates, not verified vulnerabilities.",
            "A reproduced signal still requires human impact and scope review.",
            "This report does not authorize disclosure or submission.",
        ],
    }


def _cell(value) -> str:
    if value is None:
        return "—"
    value = str(value).replace("\r", " ").replace("\n", " ")
    dangerous = "\\`[]<>!|"
    return "".join(
        f"&#{ord(character)};"
        if (character in dangerous or ord(character) < 32
            or 0x7f <= ord(character) <= 0x9f
            or unicodedata.category(character) == "Cf")
        else character for character in value)


def markdown(report: dict) -> str:
    rows = []
    for finding in report["findings"]:
        location = _cell(finding["path"])
        if finding["parameter"]:
            location += " (" + _cell(finding["parameter"]) + ")"
        rows.append("| {} | {} | {} | {} |".format(
            finding["number"], _cell(finding["kind"]), location,
            _cell(finding["proof_state"])))
    table = ("\n".join(rows) if rows else
             "| — | No candidate signals recorded | — | — |")
    limitations = "\n".join("- " + item for item in report["limitations"])
    return """# {title}

## Assessment summary

- **Target:** `{origin}`
- **Job:** `{job_id}`
- **Scan:** {scan_state}
- **Independent proof:** {proof_state}
- **Requests:** {request_count} of {request_budget}
- **Pages and assets inventoried:** {asset_count}
- **JSON API endpoints inventoried:** {api_endpoint_count}
- **Exact web service:** {service_summary}
- **Independent service recheck:** {proof_service_summary}
- **Candidate signals:** {finding_count}

## Findings

| # | Candidate signal | Location | Independent recheck |
|---:|---|---|---|
{table}

## Evidence integrity

- Scan evidence SHA-256: `{scan_hash}`
- Proof evidence SHA-256: `{proof_hash}`

## Limitations

{limitations_text}
""".format(title=_cell(report['title']), origin=_cell(report['origin']),
           job_id=_cell(report['job_id']), scan_state=_cell(report['scan_state']),
           proof_state=_cell(report['proof_state']),
           request_count=report['request_count'], request_budget=report['request_budget'],
           asset_count=report['asset_count'], api_endpoint_count=report['api_endpoint_count'],
           finding_count=report['finding_count'], table=table,
           service_summary=("{application_protocol} on TCP {port} returned HTTP {http_status}".format(
               **report["service"]) if report["service"] else "not available"),
           proof_service_summary=("{application_protocol} on TCP {port} returned HTTP {http_status}".format(
               **report["proof_service"]) if report["proof_service"] else "not available"),
           scan_hash=_cell(report["scan_evidence_sha256"]),
           proof_hash=_cell(report["proof_evidence_sha256"] or "not available"),
           limitations_text=limitations)
