from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest

from fastapi.testclient import TestClient
from sqlalchemy import delete, insert, select, text, update

from chosenbbh.accounts import Accounts
from chosenbbh.authorized_targets import AuthorizedTargets
from chosenbbh.accounts import AccessDenied
from chosenbbh.api import create_api
from chosenbbh.database import (authorized_targets, initialize_database,
    make_engine, owned_web_probe_jobs, schema_revisions,
    target_authorization_expiries, users)
from chosenbbh.owned_web_probe_jobs import OwnedWebProbeJobs
from chosenbbh.owned_web_recheck_jobs import OwnedWebRecheckJobs


class _Fixture(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            body = b'<a href="/search?q=hello">Search</a>'
        elif self.path.startswith("/search"):
            body = self.path.encode("utf-8")
        else:
            body = b"not found"
        self.send_response(200 if self.path != "/missing" else 404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class AuthorizedTargetWorkflowTests(unittest.TestCase):
    def test_authenticated_dashboard_api_registers_runs_and_revokes_target(self):
        with TemporaryDirectory() as directory:
            engine = make_engine("sqlite:///" + str(Path(directory) / "api.db"))
            initialize_database(engine)
            accounts = Accounts(engine)
            accounts.bootstrap_owner("owner@example.test", "controlled-owner-password")
            token = accounts.login("owner@example.test", "controlled-owner-password")
            headers = {"Authorization": "Bearer " + token}
            client = TestClient(create_api(engine, require_tls=False))
            try:
                response = client.post("/authorized-targets/private", headers=headers, json={
                    "label": "Owned API fixture",
                    "origin": "http://127.0.0.1:9099/",
                    "authorization_reference": "Owned disposable test environment",
                })
                self.assertEqual(response.status_code, 201, response.text)
                target = response.json()
                self.assertEqual(client.get("/authorized-targets", headers=headers).json()[0]["id"],
                                 target["id"])
                queued = client.post("/owned-web-probe-jobs", headers=headers,
                                     json={"target_id": target["id"]})
                self.assertEqual(queued.status_code, 202, queued.text)
                missing = client.post("/owned-web-probe-jobs", headers=headers,
                                      json={})
                self.assertEqual(missing.status_code, 422, missing.text)
                self.assertEqual(client.post(
                    f"/authorized-targets/{target['id']}/revoke",
                    headers=headers, json={}).status_code, 204)
                rejected = client.post("/owned-web-probe-jobs", headers=headers,
                                       json={"target_id": target["id"]})
                self.assertEqual(rejected.status_code, 403)
            finally:
                client.close()
                engine.dispose()

    def test_registered_owned_target_runs_probe_and_independent_recheck(self):
        with TemporaryDirectory() as directory:
            engine = make_engine("sqlite:///" + str(Path(directory) / "workflow.db"))
            initialize_database(engine)
            owner_id = "00000000-0000-0000-0000-000000000071"
            with engine.begin() as conn:
                conn.execute(insert(users).values(
                    id=owner_id, email="owner@example.test",
                    password_hash="test-only", role="owner", active=True))
            actor = {"id": owner_id, "role": "owner"}
            server = ThreadingHTTPServer(("127.0.0.1", 0), _Fixture)
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                registry = AuthorizedTargets(engine)
                target = registry.create_private(
                    actor, label="Owned fixture",
                    origin=f"http://127.0.0.1:{server.server_port}/",
                    authorization_reference="Disposable fixture owned by test operator")
                self.assertEqual(target["authorization_state"], "owner_attested")
                self.assertTrue(target["execution_supported"])
                self.assertEqual(target["origin"],
                                 f"http://127.0.0.1:{server.server_port}")

                queue = OwnedWebProbeJobs(engine)
                identifier = queue.enqueue(actor, target["id"])
                self.assertTrue(queue.run_once())
                scan = queue.get(actor, identifier)
                self.assertEqual(scan["state"], "succeeded")
                self.assertEqual(scan["recheck"]["state"], "queued")
                self.assertTrue(OwnedWebRecheckJobs(engine).run_once())
                scan = queue.get(actor, identifier)
                self.assertEqual(scan["recheck"]["state"], "succeeded")

                registry.revoke(actor, target["id"])
                self.assertFalse(registry.get(actor, target["id"])["active"])
                with self.assertRaises(AccessDenied):
                    queue.enqueue(actor, target["id"])
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)
                engine.dispose()

    def test_public_or_path_bearing_origins_are_not_treated_as_owned_private(self):
        with self.assertRaises(ValueError):
            from chosenbbh.authorized_targets import _private_origin
            _private_origin("https://example.com")
        with self.assertRaises(ValueError):
            from chosenbbh.authorized_targets import _private_origin
            _private_origin("http://127.0.0.1/admin")
        for origin in ("http://127.0.0.1:0", "https://10.0.0.1:0"):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                from chosenbbh.authorized_targets import _private_origin
                _private_origin(origin)
        for origin in (
            "http://169.254.169.254",
            "http://169.254.1.1",
            "http://[fe80::1]",
            "http://192.0.2.1",
        ):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                from chosenbbh.authorized_targets import _private_origin
                _private_origin(origin)

    def test_only_loopback_rfc1918_and_unique_local_addresses_are_private(self):
        from chosenbbh.authorized_targets import _private_origin
        for origin in (
            "http://127.0.0.1:8080",
            "http://10.1.2.3",
            "http://172.16.1.2",
            "http://192.168.1.2",
            "http://[::1]",
            "http://[fd00::1]",
        ):
            with self.subTest(origin=origin):
                self.assertEqual(_private_origin(origin), origin)

    def test_existing_link_local_target_and_job_are_refused_before_network_use(self):
        with TemporaryDirectory() as directory:
            engine = make_engine("sqlite:///" + str(Path(directory) / "legacy.db"))
            initialize_database(engine)
            owner_id = "00000000-0000-0000-0000-000000000071"
            target_id = "00000000-0000-0000-0000-000000000072"
            job_id = "00000000-0000-0000-0000-000000000073"
            actor = {"id": owner_id, "role": "owner"}
            with engine.begin() as conn:
                conn.execute(insert(users).values(
                    id=owner_id, email="owner@example.test",
                    password_hash="test-only", role="owner", active=True))
                conn.execute(insert(authorized_targets).values(
                    id=target_id, owner_id=owner_id, kind="owned_private",
                    label="Legacy metadata target", origin="http://169.254.169.254",
                    authorization_reference="Historical unsafe row",
                    authorization_state="owner_attested",
                    execution_supported=True, active=True, created_at=1))
                conn.execute(insert(owned_web_probe_jobs).values(
                    id=job_id, owner_id=owner_id,
                    origin="http://169.254.169.254", state="queued",
                    attempts=0, created_at=1, request_budget=40))
            queue = OwnedWebProbeJobs(engine)
            try:
                with self.assertRaises(AccessDenied):
                    queue.enqueue(actor, target_id)
                self.assertTrue(queue.run_once())
                saved = queue.get(actor, job_id)
                self.assertEqual(saved["state"], "failed")
                self.assertEqual(saved["error_code"], "authorization_missing")
            finally:
                engine.dispose()

    def test_expired_target_requires_explicit_owner_renewal(self):
        with TemporaryDirectory() as directory:
            engine = make_engine("sqlite:///" + str(Path(directory) / "expiry.db"))
            initialize_database(engine)
            owner_id = "00000000-0000-0000-0000-000000000081"
            actor = {"id": owner_id, "role": "owner"}
            with engine.begin() as conn:
                conn.execute(insert(users).values(id=owner_id,
                    email="owner@example.test", password_hash="test-only",
                    role="owner", active=True))
            registry = AuthorizedTargets(engine)
            target = registry.create_private(actor, label="Expiring fixture",
                origin="http://127.0.0.1:9098",
                authorization_reference="Owner-controlled fixture")
            self.assertGreater(target["expires_at"], target["created_at"])
            with engine.begin() as conn:
                conn.execute(update(target_authorization_expiries).where(
                    target_authorization_expiries.c.target_id == target["id"]
                ).values(expires_at=target["created_at"],
                         renewed_at=target["created_at"] - 1))
            with self.assertRaises(AccessDenied):
                OwnedWebProbeJobs(engine).enqueue(actor, target["id"])
            renewed = registry.renew(actor, target["id"])
            self.assertGreater(renewed["expires_at"], renewed["renewed_at"])
            self.assertGreater(renewed["expires_at"], target["created_at"])
            self.assertIsInstance(OwnedWebProbeJobs(engine).enqueue(
                actor, target["id"]), str)
            engine.dispose()

    def test_migration_backfills_legacy_target_expiry_without_extending_it(self):
        with TemporaryDirectory() as directory:
            engine = make_engine("sqlite:///" + str(Path(directory) / "legacy-expiry.db"))
            initialize_database(engine)
            owner_id = "00000000-0000-0000-0000-000000000091"
            target_id = "00000000-0000-0000-0000-000000000092"
            with engine.begin() as conn:
                conn.execute(insert(users).values(id=owner_id,
                    email="legacy@example.test", password_hash="test-only",
                    role="owner", active=True))
                conn.execute(insert(authorized_targets).values(
                    id=target_id, owner_id=owner_id, kind="owned_private",
                    label="Legacy fixture", origin="http://127.0.0.1:9097",
                    authorization_reference="Historical owner authorization",
                    authorization_state="owner_attested",
                    execution_supported=True, active=True, created_at=100,
                    revoked_at=None))
                conn.execute(delete(schema_revisions).where(
                    schema_revisions.c.version == 79))
                conn.execute(text("DROP TABLE target_authorization_expiries"))
            initialize_database(engine)
            with engine.connect() as conn:
                expiry = conn.execute(select(
                    target_authorization_expiries.c.expires_at).where(
                    target_authorization_expiries.c.target_id == target_id
                )).scalar_one()
            self.assertEqual(expiry, 100 + 30 * 86400)
            engine.dispose()


if __name__ == "__main__":
    unittest.main()
