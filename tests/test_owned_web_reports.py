from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from fastapi.testclient import TestClient
from sqlalchemy import insert

from chosenbbh.accounts import Accounts
from chosenbbh.api import create_api
from chosenbbh.database import (initialize_database, make_engine,
    owned_web_probe_jobs, owned_web_recheck_jobs)
from chosenbbh.owned_web_reports import build, markdown


def completed_job():
    return {
        "id": "00000000-0000-0000-0000-000000000091",
        "origin": "http://127.0.0.1:9099",
        "state": "succeeded",
        "attempts": 1,
        "created_at": 10,
        "started_at": 11,
        "finished_at": 12,
        "request_budget": 40,
        "error_code": None,
        "result": {
            "requests": 4,
            "assets": [{"path": "/", "content_type": "text/html"}],
            "api_endpoints": [{"path": "/status", "content_type": "application/json"}],
            "service": {"transport": "tcp", "application_protocol": "http",
                        "host": "127.0.0.1", "port": 9099,
                        "reachable": True, "http_status": 200},
            "findings": [{
                "kind": "reflected_input",
                "path": "/search",
                "parameter": "q",
                "status": "suspected",
                "evidence": "bounded evidence",
            }],
        },
        "recheck": {
            "state": "succeeded",
            "error_code": None,
            "result": {"service": {"transport": "tcp",
                        "application_protocol": "http", "host": "127.0.0.1",
                        "port": 9099, "reachable": True, "http_status": 200},
                       "observations": [{"state": "reproduced"}]},
        },
    }


class OwnedWebReportsTests(unittest.TestCase):
    def test_report_is_evidence_bound_and_does_not_claim_a_vulnerability(self):
        report = build(completed_job())
        self.assertEqual(report["finding_count"], 1)
        self.assertEqual(report["asset_count"], 1)
        self.assertEqual(report["api_endpoint_count"], 1)
        self.assertEqual(report["service"]["port"], 9099)
        self.assertTrue(report["proof_service"]["reachable"])
        self.assertEqual(report["proof_state"], "succeeded")
        self.assertEqual(report["findings"][0]["proof_state"], "reproduced")
        self.assertEqual(report["findings"][0]["classification"],
                         "candidate_signal_not_verified_vulnerability")
        self.assertEqual(len(report["scan_evidence_sha256"]), 64)
        self.assertEqual(len(report["proof_evidence_sha256"]), 64)
        document = markdown(report)
        self.assertIn("ChosenBBH owned-target security assessment", document)
        self.assertIn("Candidate signals", document)
        self.assertIn("Pages and assets inventoried", document)
        self.assertIn("JSON API endpoints inventoried", document)
        self.assertIn("Exact web service", document)
        self.assertIn("Independent service recheck", document)
        self.assertIn("Scanner signals are candidates, not verified vulnerabilities", document)
        self.assertIn(report["scan_evidence_sha256"], document)
        self.assertNotIn("verified vulnerability: yes", document.lower())

    def test_incomplete_or_malformed_scan_cannot_generate_report(self):
        queued = completed_job()
        queued["state"] = "queued"
        with self.assertRaises(ValueError):
            build(queued)
        malformed = completed_job()
        malformed["result"] = {"findings": "not-a-list"}
        with self.assertRaises(ValueError):
            build(malformed)

    def test_authenticated_api_serves_json_and_markdown_from_saved_evidence(self):
        with TemporaryDirectory() as directory:
            engine = make_engine("sqlite:///" + str(Path(directory) / "reports.db"))
            initialize_database(engine)
            accounts = Accounts(engine)
            accounts.bootstrap_owner("owner@example.test", "controlled-owner-password")
            token = accounts.login("owner@example.test", "controlled-owner-password")
            actor = accounts.authenticate(token)
            job = completed_job()
            with engine.begin() as conn:
                conn.execute(insert(owned_web_probe_jobs).values(
                    id=job["id"], owner_id=actor["id"], origin=job["origin"],
                    state=job["state"], attempts=job["attempts"],
                    created_at=job["created_at"], started_at=job["started_at"],
                    finished_at=job["finished_at"], request_budget=job["request_budget"],
                    result=job["result"], error_code=None))
                conn.execute(insert(owned_web_recheck_jobs).values(
                    scan_job_id=job["id"], state="succeeded", attempts=1,
                    created_at=11, finished_at=13, result=job["recheck"]["result"],
                    error_code=None))
            client = TestClient(create_api(engine, require_tls=False))
            headers = {"Authorization": "Bearer " + token}
            try:
                json_response = client.get(
                    f"/owned-web-probe-jobs/{job['id']}/report", headers=headers)
                self.assertEqual(json_response.status_code, 200, json_response.text)
                self.assertEqual(json_response.json()["finding_count"], 1)
                document = client.get(
                    f"/owned-web-probe-jobs/{job['id']}/report.md", headers=headers)
                self.assertEqual(document.status_code, 200, document.text)
                self.assertIn("text/markdown", document.headers["content-type"])
                self.assertEqual(document.headers["cache-control"], "no-store")
                self.assertIn(job["id"], document.headers["content-disposition"])
                self.assertIn("Independent proof", document.text)
                self.assertEqual(client.get(
                    f"/owned-web-probe-jobs/{job['id']}/report").status_code, 401)
            finally:
                client.close()
                engine.dispose()


if __name__ == "__main__":
    unittest.main()
