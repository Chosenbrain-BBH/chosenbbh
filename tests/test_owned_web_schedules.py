from pathlib import Path
from tempfile import TemporaryDirectory
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
import unittest

from fastapi.testclient import TestClient

from chosenbbh.accounts import Accounts
from chosenbbh.api import create_api
from chosenbbh.authorized_targets import AuthorizedTargets
from chosenbbh.database import initialize_database, make_engine
from chosenbbh.owned_web_probe_jobs import OwnedWebProbeJobs
from chosenbbh.owned_web_recheck_jobs import OwnedWebRecheckJobs
from chosenbbh.owned_web_reports import build
from chosenbbh.owned_web_schedules import OwnedWebSchedules


class _MonitorFixture(BaseHTTPRequestHandler):
    def do_GET(self):
        body = (b'<a href="/health?check=1">Health</a>' if self.path == "/"
                else self.path.encode("utf-8"))
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class OwnedWebSchedulesTests(unittest.TestCase):
    def _fixture(self, directory):
        engine = make_engine("sqlite:///" + str(Path(directory) / "schedules.db"))
        initialize_database(engine)
        accounts = Accounts(engine)
        accounts.bootstrap_owner("owner@example.test", "controlled-owner-password")
        token = accounts.login("owner@example.test", "controlled-owner-password")
        actor = accounts.authenticate(token)
        target = AuthorizedTargets(engine).create_private(
            actor, label="Owned monitor fixture", origin="http://127.0.0.1:9099",
            authorization_reference="Owned disposable monitoring fixture")
        return engine, accounts, token, actor, target

    def test_due_schedule_queues_one_job_and_reauthorization_stops_it(self):
        with TemporaryDirectory() as directory:
            engine, _, _, actor, target = self._fixture(directory)
            try:
                manager = OwnedWebSchedules(engine)
                schedule = manager.create(actor, target["id"], 3600)
                self.assertTrue(schedule["enabled"])
                self.assertIsNone(schedule["last_queued_at"])
                due = schedule["next_run_at"]
                self.assertEqual(manager.tick(now=due), 1)
                jobs = OwnedWebProbeJobs(engine).list(actor)
                self.assertEqual(len(jobs), 1)
                self.assertEqual(jobs[0]["origin"], target["origin"])
                self.assertEqual(jobs[0]["state"], "queued")
                self.assertEqual(manager.tick(now=due), 0)
                refreshed = manager.get(actor, schedule["id"])
                self.assertEqual(refreshed["last_queued_at"], due)
                self.assertGreater(refreshed["next_run_at"], due)

                AuthorizedTargets(engine).revoke(actor, target["id"])
                self.assertFalse(manager.get(actor, schedule["id"])["enabled"])
            finally:
                engine.dispose()

    def test_api_creates_updates_lists_and_disables_monitoring(self):
        with TemporaryDirectory() as directory:
            engine, _, token, _, target = self._fixture(directory)
            client = TestClient(create_api(engine, require_tls=False))
            headers = {"Authorization": "Bearer " + token}
            try:
                created = client.post("/owned-web-schedules", headers=headers,
                    json={"target_id": target["id"], "interval_seconds": 86400})
                self.assertEqual(created.status_code, 201, created.text)
                schedule = created.json()
                self.assertEqual(schedule["interval_seconds"], 86400)
                updated = client.post("/owned-web-schedules", headers=headers,
                    json={"target_id": target["id"], "interval_seconds": 604800})
                self.assertEqual(updated.status_code, 201, updated.text)
                self.assertEqual(updated.json()["id"], schedule["id"])
                self.assertEqual(updated.json()["interval_seconds"], 604800)
                listed = client.get("/owned-web-schedules", headers=headers)
                self.assertEqual(listed.status_code, 200)
                self.assertEqual(len(listed.json()), 1)
                self.assertEqual(client.post(
                    f"/owned-web-schedules/{schedule['id']}/disable",
                    headers=headers, json={}).status_code, 204)
                self.assertFalse(client.get(
                    "/owned-web-schedules", headers=headers).json()[0]["enabled"])
                invalid = client.post("/owned-web-schedules", headers=headers,
                    json={"target_id": target["id"], "interval_seconds": 3599})
                self.assertEqual(invalid.status_code, 422)
                self.assertEqual(client.get("/owned-web-schedules").status_code, 401)
            finally:
                client.close()
                engine.dispose()

    def test_scheduled_monitoring_completes_scan_proof_and_report(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _MonitorFixture)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        with TemporaryDirectory() as directory:
            engine = make_engine("sqlite:///" + str(Path(directory) / "monitor.db"))
            initialize_database(engine)
            accounts = Accounts(engine)
            accounts.bootstrap_owner("owner@example.test", "controlled-owner-password")
            token = accounts.login("owner@example.test", "controlled-owner-password")
            actor = accounts.authenticate(token)
            try:
                target = AuthorizedTargets(engine).create_private(
                    actor, label="Live owned monitor fixture",
                    origin=f"http://127.0.0.1:{server.server_port}",
                    authorization_reference="Owned disposable end-to-end fixture")
                manager = OwnedWebSchedules(engine)
                schedule = manager.create(actor, target["id"], 3600)
                self.assertEqual(manager.tick(now=schedule["next_run_at"]), 1)
                probe = OwnedWebProbeJobs(engine)
                self.assertTrue(probe.run_once())
                job = probe.list(actor)[0]
                self.assertEqual(job["state"], "succeeded")
                self.assertTrue(OwnedWebRecheckJobs(engine).run_once())
                job = probe.get(actor, job["id"])
                self.assertEqual(job["recheck"]["state"], "succeeded")
                report = build(job)
                self.assertEqual(report["scan_state"], "succeeded")
                self.assertEqual(report["proof_state"], "succeeded")
            finally:
                engine.dispose()
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
