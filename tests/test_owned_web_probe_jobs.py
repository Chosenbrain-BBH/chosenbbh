from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import patch
from sqlalchemy import insert
from sqlalchemy import select, update

from chosenbbh.authorized_targets import AuthorizedTargets
from chosenbbh.database import (initialize_database, make_engine,
    owned_web_probe_jobs, users)
from chosenbbh.dashboard import Dashboard
from chosenbbh.owned_web_probe_jobs import OwnedWebProbeJobs
from chosenbbh.owned_web_recheck_jobs import OwnedWebRecheckJobs


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = (b'<a href="/search?q=one">Search</a>' if self.path == "/"
                else self.path.encode())
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class OwnedWebProbeJobsTest(unittest.TestCase):
    def test_expired_running_probe_is_not_replayed(self):
        with TemporaryDirectory() as directory:
            engine = make_engine("sqlite:///" + str(Path(directory) / "expired.db"))
            initialize_database(engine)
            owner = "00000000-0000-0000-0000-000000000021"
            actor = {"id": owner, "role": "owner"}
            with engine.begin() as conn:
                conn.execute(insert(users).values(id=owner,
                    email="owner@example.test", password_hash="test-only",
                    role="owner", active=True))
            target = AuthorizedTargets(engine).create_private(actor,
                label="Expired fixture", origin="http://127.0.0.1:9",
                authorization_reference="Disposable local fixture")
            queue = OwnedWebProbeJobs(engine)
            identifier = queue.enqueue(actor, target["id"])
            with engine.begin() as conn:
                conn.execute(update(owned_web_probe_jobs).where(
                    owned_web_probe_jobs.c.id == identifier).values(
                        state="running", attempts=1, lease_token="expired",
                        lease_until=0, started_at=0))
            with patch("chosenbbh.owned_web_probe_jobs.scan") as scanner:
                self.assertFalse(queue.run_once())
            scanner.assert_not_called()
            with engine.connect() as conn:
                row = conn.execute(select(owned_web_probe_jobs.c.state,
                    owned_web_probe_jobs.c.error_code).where(
                        owned_web_probe_jobs.c.id == identifier)).one()
            self.assertEqual(tuple(row), ("failed", "uncertain_network_activity"))
            engine.dispose()

    def test_nuclei_request_is_reserved_and_counted_in_job_budget(self):
        with TemporaryDirectory() as directory:
            engine = make_engine("sqlite:///" + str(Path(directory) / "budget.db"))
            initialize_database(engine)
            owner = "00000000-0000-0000-0000-000000000022"
            actor = {"id": owner, "role": "owner"}
            with engine.begin() as conn:
                conn.execute(insert(users).values(id=owner,
                    email="owner2@example.test", password_hash="test-only",
                    role="owner", active=True))
            target = AuthorizedTargets(engine).create_private(actor,
                label="Budget fixture", origin="http://127.0.0.1:9",
                authorization_reference="Disposable local fixture")
            queue = OwnedWebProbeJobs(engine)
            identifier = queue.enqueue(actor, target["id"])
            built_in = {"profile": "owned-web-probe-v1", "origin": target["origin"],
                "requests": 39, "budget": 39, "findings": [],
                "observations": [], "assets": [], "api_endpoints": []}
            with patch("chosenbbh.owned_web_probe_jobs.nuclei_enabled",
                       return_value=True), patch(
                       "chosenbbh.owned_web_probe_jobs.scan",
                       return_value=built_in) as scanner, patch(
                       "chosenbbh.owned_web_probe_jobs.scan_nuclei",
                       return_value={"request_count": 1}) as nuclei:
                self.assertTrue(queue.run_once())
            self.assertEqual(scanner.call_args.kwargs["max_requests"], 39)
            nuclei.assert_called_once()
            result = queue.get(actor, identifier)["result"]
            self.assertEqual(result["requests"], 40)
            self.assertEqual(result["budget"], 40)
            engine.dispose()

    def test_owner_queue_worker_and_dashboard(self):
        with TemporaryDirectory() as directory:
            engine = make_engine("sqlite:///" + str(Path(directory) / "jobs.db"))
            initialize_database(engine)
            owner = "00000000-0000-0000-0000-000000000011"
            other = "00000000-0000-0000-0000-000000000012"
            with engine.begin() as conn:
                for identifier in (owner, other):
                    conn.execute(insert(users).values(id=identifier,
                        email=identifier + "@example.test", password_hash="test-only",
                        role="owner", active=True))
            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            origin = f"http://127.0.0.1:{server.server_port}"
            try:
                actor = {"id": owner, "role": "owner"}
                target = AuthorizedTargets(engine).create_private(
                    actor, label="Owned worker fixture", origin=origin,
                    authorization_reference="Disposable local fixture")
                queue = OwnedWebProbeJobs(engine)
                identifier = queue.enqueue(actor, target["id"])
                self.assertEqual(queue.get(actor, identifier)["state"], "queued")
                self.assertEqual(queue.list({"id": other, "role": "owner"}), [])
                self.assertTrue(queue.run_once())
                result = queue.get(actor, identifier)
                self.assertEqual(result["state"], "succeeded")
                self.assertEqual(result["result"]["requests"], 4)
                self.assertEqual(result["result"]["tool_results"], [])
                self.assertEqual(result["recheck"]["state"], "queued")
                self.assertTrue(OwnedWebRecheckJobs(engine).run_once())
                result = queue.get(actor, identifier)
                self.assertEqual(result["recheck"]["state"], "succeeded")
                self.assertEqual(result["recheck"]["result"]["observations"], [])
                snapshot = Dashboard(engine).snapshot(actor)
                self.assertEqual(snapshot["owned_web_probe"]["jobs"]["succeeded"], 1)
                self.assertEqual(snapshot["owned_web_probe"]["rechecks"]["succeeded"], 1)
                self.assertEqual(snapshot["owned_web_probe"]["latest"]["id"], identifier)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)
                engine.dispose()


if __name__ == "__main__":
    unittest.main()
