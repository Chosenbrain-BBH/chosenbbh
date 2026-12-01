from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest

from fastapi.testclient import TestClient

from chosenbbh.accounts import Accounts
from chosenbbh.api import create_api
from chosenbbh.database import initialize_database, make_engine
from chosenbbh.owned_web_probe_jobs import OwnedWebProbeJobs
from chosenbbh.owned_web_recheck_jobs import OwnedWebRecheckJobs


class _TeamFixture(BaseHTTPRequestHandler):
    def do_GET(self):
        body = (b'<a href="/search?q=team">Search</a>'
                if self.path == "/" else self.path.encode("utf-8"))
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class TeamCollaborationTests(unittest.TestCase):
    def test_invited_reviewer_follows_completed_work_without_execution_control(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _TeamFixture)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        with TemporaryDirectory() as directory:
            engine = make_engine("sqlite:///" + str(Path(directory) / "team.db"))
            initialize_database(engine)
            accounts = Accounts(engine)
            accounts.bootstrap_owner("owner@example.test", "controlled-owner-password")
            owner_token = accounts.login("owner@example.test", "controlled-owner-password")
            owner_headers = {"Authorization": "Bearer " + owner_token}
            client = TestClient(create_api(engine, require_tls=False))
            try:
                invited = client.post("/invitations", headers=owner_headers, json={
                    "email": "reviewer@example.test", "role": "reviewer",
                })
                self.assertEqual(invited.status_code, 201, invited.text)
                invitation = invited.json()["invitation"]
                registered = client.post("/auth/register", json={
                    "invitation": invitation, "email": "reviewer@example.test",
                    "password": "controlled-reviewer-password",
                })
                self.assertEqual(registered.status_code, 201, registered.text)
                reviewer_login = client.post("/auth/login", json={
                    "email": "reviewer@example.test",
                    "password": "controlled-reviewer-password",
                })
                self.assertEqual(reviewer_login.status_code, 200, reviewer_login.text)
                reviewer_headers = {"Authorization":
                                    "Bearer " + reviewer_login.json()["access_token"]}

                target_response = client.post("/authorized-targets/private",
                    headers=owner_headers, json={
                        "label": "Owned team fixture",
                        "origin": f"http://127.0.0.1:{server.server_port}",
                        "authorization_reference":
                            "Disposable fixture owned by the test operator",
                    })
                self.assertEqual(target_response.status_code, 201, target_response.text)
                target = target_response.json()
                schedule = client.post("/owned-web-schedules", headers=owner_headers,
                    json={"target_id": target["id"], "interval_seconds": 86400})
                self.assertEqual(schedule.status_code, 201, schedule.text)
                queued = client.post("/owned-web-probe-jobs", headers=owner_headers,
                    json={"target_id": target["id"]})
                self.assertEqual(queued.status_code, 202, queued.text)
                job_id = queued.json()["job_id"]
                self.assertTrue(OwnedWebProbeJobs(engine).run_once())
                self.assertTrue(OwnedWebRecheckJobs(engine).run_once())

                team = client.get("/team", headers=reviewer_headers)
                self.assertEqual(team.status_code, 200, team.text)
                self.assertFalse(team.json()["can_manage"])
                self.assertEqual(team.json()["invitations"], [])
                self.assertEqual({member["email"] for member in team.json()["members"]},
                    {"owner@example.test", "reviewer@example.test"})
                self.assertEqual(client.get("/dashboard",
                    headers=reviewer_headers).status_code, 403)
                self.assertEqual(client.get("/team-workspace",
                    headers=reviewer_headers).status_code, 200)
                self.assertEqual(client.get("/authorized-targets",
                    headers=reviewer_headers).json()[0]["id"], target["id"])
                jobs = client.get("/owned-web-probe-jobs",
                                  headers=reviewer_headers).json()
                self.assertEqual(jobs[0]["id"], job_id)
                self.assertEqual(jobs[0]["state"], "succeeded")
                self.assertEqual(jobs[0]["recheck"]["state"], "succeeded")
                self.assertEqual(client.get(
                    f"/owned-web-probe-jobs/{job_id}/report",
                    headers=reviewer_headers).status_code, 200)
                self.assertEqual(client.get(
                    f"/owned-web-probe-jobs/{job_id}/report.md",
                    headers=reviewer_headers).status_code, 200)
                self.assertEqual(len(client.get("/owned-web-schedules",
                    headers=reviewer_headers).json()), 1)
                self.assertEqual(client.get("/platform-connections",
                    headers=reviewer_headers).status_code, 200)

                denied = [
                    client.post("/authorized-targets/private", headers=reviewer_headers,
                        json={"label": "Denied", "origin": "http://127.0.0.1:9",
                              "authorization_reference": "Denied"}),
                    client.post("/owned-web-probe-jobs", headers=reviewer_headers,
                        json={"target_id": target["id"]}),
                    client.post("/owned-web-schedules", headers=reviewer_headers,
                        json={"target_id": target["id"], "interval_seconds": 3600}),
                    client.post(f"/authorized-targets/{target['id']}/revoke",
                        headers=reviewer_headers, json={}),
                    client.post("/invitations", headers=reviewer_headers,
                        json={"email": "other@example.test", "role": "reviewer"}),
                    client.post("/platform-connections/hackerone/setup",
                        headers=reviewer_headers, json={}),
                ]
                self.assertTrue(all(response.status_code == 403 for response in denied),
                                [response.status_code for response in denied])

                reviewer_notifications = client.get("/team-notifications",
                    headers=reviewer_headers).json()
                self.assertGreaterEqual(reviewer_notifications["unread"], 1)
                notification_id = reviewer_notifications["items"][0]["id"]
                self.assertEqual(client.post(
                    f"/team-notifications/{notification_id}/read",
                    headers=reviewer_headers, json={}).status_code, 204)
                reviewer_items = client.get("/team-notifications",
                    headers=reviewer_headers).json()["items"]
                self.assertTrue(next(item for item in reviewer_items
                    if item["id"] == notification_id)["read"])
                owner_items = client.get("/team-notifications",
                    headers=owner_headers).json()["items"]
                self.assertFalse(next(item for item in owner_items
                    if item["id"] == notification_id)["read"])

                accounts.bootstrap_owner("other-owner@example.test",
                                         "controlled-other-owner-password")
                other_token = accounts.login("other-owner@example.test",
                                             "controlled-other-owner-password")
                other_headers = {"Authorization": "Bearer " + other_token}
                self.assertEqual(client.get("/authorized-targets",
                    headers=other_headers).json(), [])
                self.assertEqual(client.get("/team-notifications",
                    headers=other_headers).json()["items"], [])
            finally:
                client.close()
                engine.dispose()
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
