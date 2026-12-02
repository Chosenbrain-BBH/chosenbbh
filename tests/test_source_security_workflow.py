import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from fastapi.testclient import TestClient

from chosenbbh.accounts import Accounts
from chosenbbh.api import create_api
from chosenbbh.database import initialize_database, make_engine
from chosenbbh.source_security_jobs import SourceSecurityJobs
from chosenbbh.source_security_recheck import recheck
from chosenbbh.source_security_recheck_jobs import SourceSecurityRecheckJobs

MANIFEST_KEY = "source-security-test-key-0000000000000001"


class SourceSecurityWorkflowTests(unittest.TestCase):
    @staticmethod
    def _fixture(project: Path) -> None:
        project.mkdir()
        (project / "app.py").write_text(
            'API_KEY = "fixture-secret-value-123"\n'
            'DEBUG = True\n'
            'TLS_VERIFY = False\n'
            'ALLOW_ORIGINS = ["*"]\n'
            'def render(user_input):\n'
            '    return eval(user_input)\n', encoding="utf-8")
        (project / "requirements.txt").write_text(
            "flask>=2.0\nrequests\n", encoding="utf-8")
        (project / "package.json").write_text(json.dumps({
            "dependencies": {"express": "^4.18.0"},
        }), encoding="utf-8")
        (project / "Dockerfile").write_text(
            "FROM python:3.12\nCOPY . /app\n", encoding="utf-8")
        (project / "compose.yml").write_text(
            "services:\n  app:\n    privileged: true\n", encoding="utf-8")
        (project / "infra.tf").write_text(
            'cidr_blocks = ["0.0.0.0/0"]\n', encoding="utf-8")

    def test_authorized_source_scan_proof_report_and_team_boundaries(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            research = root / "research"
            research.mkdir()
            project_folder = research / "owned-fixture"
            self._fixture(project_folder)
            engine = make_engine("sqlite:///" + str(root / "source.db"))
            initialize_database(engine)
            accounts = Accounts(engine)
            accounts.bootstrap_owner("owner@example.test",
                                     "controlled-owner-password")
            owner_headers = {"Authorization": "Bearer " + accounts.login(
                "owner@example.test", "controlled-owner-password")}
            client = TestClient(create_api(engine, require_tls=False))
            try:
                traversal = client.post("/source-projects", headers=owner_headers,
                    json={"label": "Outside", "relative_path": "../outside",
                          "authorization_reference": "Not valid"})
                self.assertEqual(traversal.status_code, 422, traversal.text)

                created = client.post("/source-projects", headers=owner_headers,
                    json={"label": "Owned source fixture",
                          "relative_path": "owned-fixture",
                          "authorization_reference":
                              "Disposable source fixture owned by the test operator"})
                self.assertEqual(created.status_code, 201, created.text)
                project = created.json()
                queued = client.post("/source-security-jobs",
                    headers=owner_headers, json={"project_id": project["id"]})
                self.assertEqual(queued.status_code, 202, queued.text)
                job_id = queued.json()["job_id"]
                self.assertTrue(SourceSecurityJobs(engine, research,
                    manifest_key=MANIFEST_KEY).run_once())
                self.assertTrue(SourceSecurityRecheckJobs(engine, research,
                    manifest_key=MANIFEST_KEY).run_once())

                job = client.get(f"/source-security-jobs/{job_id}",
                                 headers=owner_headers)
                self.assertEqual(job.status_code, 200, job.text)
                payload = job.json()
                self.assertEqual(payload["state"], "succeeded")
                self.assertEqual(payload["recheck"]["state"], "succeeded")
                self.assertEqual(payload["result"]["profile"],
                                 "offline_source_security_v1")
                for category in ("source", "dependency", "secret",
                                 "configuration", "cloud", "container"):
                    self.assertGreater(payload["result"]["categories"][category],
                                       0, category)
                self.assertEqual(payload["result"]["tools"]["bandit"]["status"],
                                 "completed")
                self.assertTrue(payload["result"]["network_access_required"] is False)
                self.assertIn("source_manifest_hmac_sha256", payload["result"])
                self.assertNotIn("source_manifest_sha256", payload["result"])
                self.assertTrue(all(observation["state"] == "reproduced_signal"
                    for observation in
                    payload["recheck"]["result"]["observations"]))
                self.assertNotIn("fixture-secret-value-123",
                                 json.dumps(payload["result"]))

                dashboard = client.get("/dashboard", headers=owner_headers)
                self.assertEqual(dashboard.status_code, 200, dashboard.text)
                source_status = dashboard.json()["source_security"]
                self.assertEqual(source_status["jobs"]["succeeded"], 1)
                self.assertEqual(source_status["rechecks"]["succeeded"], 1)
                self.assertEqual(source_status["latest"]["id"], job_id)
                self.assertEqual(source_status["latest"]["finding_count"],
                                 len(payload["result"]["findings"]))

                report = client.get(f"/source-security-jobs/{job_id}/report",
                                    headers=owner_headers)
                markdown = client.get(
                    f"/source-security-jobs/{job_id}/report.md",
                    headers=owner_headers)
                self.assertEqual(report.status_code, 200, report.text)
                self.assertEqual(markdown.status_code, 200, markdown.text)
                self.assertEqual(report.json()["finding_count"],
                                 len(payload["result"]["findings"]))
                self.assertIn("not automatically verified vulnerabilities",
                              markdown.text)

                invited = client.post("/invitations", headers=owner_headers,
                    json={"email": "reviewer@example.test", "role": "reviewer"})
                invitation = invited.json()["invitation"]
                self.assertEqual(client.post("/auth/register", json={
                    "invitation": invitation, "email": "reviewer@example.test",
                    "password": "controlled-reviewer-password",
                }).status_code, 201)
                reviewer_login = client.post("/auth/login", json={
                    "email": "reviewer@example.test",
                    "password": "controlled-reviewer-password",
                })
                reviewer_headers = {"Authorization":
                    "Bearer " + reviewer_login.json()["access_token"]}
                self.assertEqual(client.get("/source-projects",
                    headers=reviewer_headers).json()[0]["id"], project["id"])
                self.assertEqual(client.get("/source-security-jobs",
                    headers=reviewer_headers).json()[0]["id"], job_id)
                self.assertEqual(client.get(
                    f"/source-security-jobs/{job_id}/report.md",
                    headers=reviewer_headers).status_code, 200)
                denied = [
                    client.post("/source-projects", headers=reviewer_headers,
                        json={"label": "Denied", "relative_path": "owned-fixture",
                              "authorization_reference": "Denied"}),
                    client.post("/source-security-jobs", headers=reviewer_headers,
                        json={"project_id": project["id"]}),
                    client.post(f"/source-projects/{project['id']}/revoke",
                        headers=reviewer_headers, json={}),
                ]
                self.assertTrue(all(response.status_code == 403
                    for response in denied),
                    [response.status_code for response in denied])
                notifications = client.get("/team-notifications",
                    headers=reviewer_headers).json()["items"]
                self.assertTrue(any(item["kind"] == "source_scan_completed"
                                    for item in notifications))
                self.assertTrue(any(item["kind"] == "source_proof_completed"
                                    for item in notifications))

                accounts.bootstrap_owner("other@example.test",
                                         "controlled-other-password")
                other_headers = {"Authorization": "Bearer " + accounts.login(
                    "other@example.test", "controlled-other-password")}
                self.assertEqual(client.get("/source-projects",
                    headers=other_headers).json(), [])
                self.assertEqual(client.get("/source-security-jobs",
                    headers=other_headers).json(), [])

                original = payload["result"]
                eval_finding = next(item for item in original["findings"]
                    if item["rule_id"] == "source.python.dynamic_eval")
                (project_folder / "notes.py").write_text(
                    "NOTE = 'The source snapshot changed without changing app.py.'\n",
                    encoding="utf-8")
                changed_with_same_signal = recheck(research, "owned-fixture",
                    original, manifest_key=MANIFEST_KEY)
                unchanged_observation = next(item for item in
                    changed_with_same_signal["observations"]
                    if item["finding_id"] == eval_finding["id"])
                self.assertEqual(unchanged_observation["state"],
                                 "source_changed_unverified")
                (project_folder / "app.py").write_text(
                    'DEBUG = False\ndef render(user_input):\n'
                    '    return user_input\n', encoding="utf-8")
                changed = recheck(research, "owned-fixture", original,
                                  manifest_key=MANIFEST_KEY)
                self.assertTrue(changed["source_changed"])
                observation = next(item for item in changed["observations"]
                    if item["finding_id"] == eval_finding["id"])
                self.assertEqual(observation["state"],
                                 "source_changed_unverified")
            finally:
                client.close()
                engine.dispose()


if __name__ == "__main__":
    unittest.main()
