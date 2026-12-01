import asyncio
import json
import os
from pathlib import Path
from types import SimpleNamespace
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from chosenbbh.accounts import Accounts, AccessDenied
from chosenbbh.api import create_api
from chosenbbh.database import initialize_database, make_engine
from chosenbbh.http_limits import RequestBodyLimitMiddleware
from chosenbbh.owned_web_probe_jobs import PROBE_LEASE_SECONDS
from chosenbbh.owned_web_recheck_jobs import RECHECK_LEASE_SECONDS
from chosenbbh.owned_web_reports import markdown
from chosenbbh.source_security_scan import SourceSecurityFailed, _bandit, scan
from chosenbbh.teams import Teams


class DaybreakSecurityFixTests(unittest.TestCase):
    def _engine(self, directory):
        engine = make_engine("sqlite:///" + str(Path(directory) / "security.db"))
        initialize_database(engine)
        return engine

    def test_request_body_limit_rejects_declared_and_streamed_oversize_bodies(self):
        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            client = TestClient(create_api(engine, require_tls=False,
                                           max_request_body_bytes=1024))
            try:
                response = client.post("/auth/login", content=b"x" * 1025,
                    headers={"content-type": "application/json"})
                self.assertEqual(response.status_code, 413, response.text)
            finally:
                client.close()
                engine.dispose()

        sent = []
        messages = iter([
            {"type": "http.request", "body": b"a" * 600, "more_body": True},
            {"type": "http.request", "body": b"b" * 600, "more_body": False},
        ])

        async def downstream(scope, receive, send):
            await receive()
            await receive()
            await send({"type": "http.response.start", "status": 200, "headers": []})

        async def receive():
            return next(messages)

        async def send(message):
            sent.append(message)

        scope = {"type": "http", "method": "POST", "path": "/auth/login",
                 "headers": []}
        asyncio.run(RequestBodyLimitMiddleware(
            downstream, max_body_bytes=1024)(scope, receive, send))
        self.assertEqual(sent[0]["status"], 413)

    def test_owner_can_revoke_an_accepted_member_and_all_sessions(self):
        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            accounts = Accounts(engine)
            owner_id = accounts.bootstrap_owner(
                "owner@example.test", "controlled-owner-password")
            owner = {"id": owner_id, "email": "owner@example.test", "role": "owner"}
            invitation = accounts.invite(owner, "member@example.test", "researcher")
            member_id = accounts.register(invitation, "member@example.test",
                                          "controlled-member-password")
            token = accounts.login("member@example.test", "controlled-member-password",
                                   source="127.0.0.1")
            self.assertEqual(accounts.authenticate(token)["id"], member_id)

            accounts.revoke_invitation(owner, __import__(
                "hashlib").sha256(invitation.encode()).hexdigest())

            with self.assertRaises(AccessDenied):
                accounts.authenticate(token)
            summary = Teams(engine).summary(owner)
            self.assertEqual([row["id"] for row in summary["members"]], [owner_id])
            self.assertEqual(summary["invitations"][0]["status"], "revoked")
            engine.dispose()

    def test_researcher_cannot_control_owner_execution_routes(self):
        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            accounts = Accounts(engine)
            owner_id = accounts.bootstrap_owner(
                "owner@example.test", "controlled-owner-password")
            owner = {"id": owner_id, "email": "owner@example.test", "role": "owner"}
            invitation = accounts.invite(owner, "member@example.test", "researcher")
            accounts.register(invitation, "member@example.test",
                              "controlled-member-password")
            token = accounts.login("member@example.test", "controlled-member-password",
                                   source="127.0.0.1")
            client = TestClient(create_api(engine, require_tls=False))
            try:
                response = client.post("/operations/pause", json={"paused": True},
                    headers={"Authorization": "Bearer " + token})
                self.assertEqual(response.status_code, 403, response.text)
            finally:
                client.close()
                engine.dispose()

    def test_rotating_emails_cannot_bypass_source_login_limit(self):
        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            accounts = Accounts(engine)
            with patch("chosenbbh.accounts.password_matches", return_value=False) as matches:
                for index in range(25):
                    with self.assertRaises(AccessDenied):
                        accounts.login(f"missing{index}@example.test", "wrong-password-value",
                                       source="198.51.100.7")
            self.assertEqual(matches.call_count, 20)
            engine.dispose()

    def test_bandit_diagnostics_never_persist_source_literals(self):
        secret = "literal-password-from-source"
        output = json.dumps({"results": [{
            "filename": "sample.py", "line_number": 1, "test_id": "B105",
            "issue_text": "Possible hardcoded password: " + secret,
            "issue_severity": "LOW", "issue_confidence": "MEDIUM",
        }]}).encode()
        completed = SimpleNamespace(returncode=1, stdout=output, stderr=b"")
        with patch("chosenbbh.source_security_scan.subprocess.run",
                   return_value=completed):
            findings, status = _bandit({"sample.py": b"password = 'secret'\n"})
        self.assertEqual(status["status"], "completed")
        self.assertNotIn(secret, json.dumps(findings))
        self.assertIn("Bandit B105 reported", findings[0]["message"])

    def test_directory_swap_cannot_escape_authorized_source_root(self):
        with TemporaryDirectory() as directory:
            root = Path(directory) / "research"
            project = root / "project"
            nested = project / "nested"
            outside = Path(directory) / "outside"
            nested.mkdir(parents=True)
            outside.mkdir()
            (nested / "safe.py").write_text("value = 1\n")
            (outside / "secret.py").write_text("password = 'outside-secret'\n")
            original_open = os.open
            swapped = False

            def racing_open(path, flags, *args, dir_fd=None, **kwargs):
                nonlocal swapped
                if path == "nested" and dir_fd is not None and not swapped:
                    swapped = True
                    nested.rename(project / "nested-original")
                    nested.symlink_to(outside, target_is_directory=True)
                return original_open(path, flags, *args, dir_fd=dir_fd, **kwargs)

            with patch("chosenbbh.source_security_scan.os.open", side_effect=racing_open):
                with self.assertRaises(SourceSecurityFailed):
                    scan(root, "project")

    def test_markdown_report_neutralizes_target_controlled_markup(self):
        hostile = "q`) <img src=https://evil.invalid/x> ![x](https://evil.invalid/y)"
        report = {
            "title": "ChosenBBH report", "origin": "http://127.0.0.1:8080",
            "job_id": "job", "scan_state": "succeeded", "proof_state": "succeeded",
            "request_count": 1, "request_budget": 40, "asset_count": 1,
            "api_endpoint_count": 0, "finding_count": 1,
            "service": None, "proof_service": None,
            "findings": [{"number": 1, "kind": "signal", "path": "/search",
                          "parameter": hostile, "proof_state": "reproduced"}],
            "scan_evidence_sha256": "a" * 64,
            "proof_evidence_sha256": "b" * 64,
            "limitations": [],
        }
        document = markdown(report)
        self.assertNotIn("<img", document)
        self.assertNotIn("![", document)
        self.assertNotIn("`)", document)
        self.assertIn("&#60;img", document)

    def test_worker_leases_exceed_their_worst_case_request_time(self):
        self.assertGreater(PROBE_LEASE_SECONDS, 40 * 5 + 30)
        self.assertGreater(RECHECK_LEASE_SECONDS, 40 * 5)

    def test_proxy_and_bootstrap_use_fixed_security_boundaries(self):
        root = Path(__file__).resolve().parents[1]
        self.assertIn("max_size 1MB",
                      (root / "deployment/Caddyfile.standalone").read_text())
        bootstrap = (root / "bootstrap.sh").read_text()
        self.assertIn("--ref must be the immutable 40-character release commit",
                      bootstrap)
        self.assertNotIn("CHOSENBBH_REPOSITORY_REF:-main", bootstrap)


if __name__ == "__main__":
    unittest.main()
