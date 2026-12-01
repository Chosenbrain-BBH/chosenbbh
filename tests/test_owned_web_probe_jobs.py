from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from sqlalchemy import insert

from chosenbbh.authorized_targets import AuthorizedTargets
from chosenbbh.database import initialize_database, make_engine, users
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
