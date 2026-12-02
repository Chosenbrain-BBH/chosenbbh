import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import socketserver
import subprocess
from tempfile import TemporaryDirectory
import threading
import time
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import insert, select, update, func

from chosenbbh.accounts import Accounts, AccessDenied, digest
from chosenbbh.api import create_api
from chosenbbh.authorized_targets import AuthorizedTargets
from chosenbbh.control import ControlStore
from chosenbbh.database import (initialize_database, make_engine, users, invitations,
    system_controls, emergency_stop_locks, login_limits, mfa_login_limits,
    account_mfa,
    owned_web_probe_jobs,
    owned_web_recheck_jobs, source_security_jobs,
    source_security_recheck_jobs, target_authorization_expiries)
from chosenbbh.http_limits import RequestBodyLimitMiddleware
from chosenbbh.jobs import ResearchQueue
from chosenbbh.research import RepositoryGrant
from chosenbbh.owned_web_probe import scan as web_scan, _query_pairs
from chosenbbh.owned_web_probe_jobs import PROBE_LEASE_SECONDS, OwnedWebProbeJobs
from chosenbbh.owned_web_recheck import recheck as web_recheck
from chosenbbh.owned_web_recheck_jobs import (
    RECHECK_LEASE_SECONDS, OwnedWebRecheckJobs)
from chosenbbh.owned_test_dispatch import (
    OwnedTestDispatchDenied, OwnedTestJobDispatcher)
from chosenbbh.owned_web_reports import markdown
from chosenbbh.owned_web_nuclei import OwnedWebNucleiDenied, _run as run_nuclei
from chosenbbh.spending import Spending
from chosenbbh.source_security_scan import (
    SourceSecurityFailed, _bandit, _read_regular, scan)
from chosenbbh.source_security_reports import markdown as source_markdown
from chosenbbh.source_projects import SourceProjects
from chosenbbh.source_security_jobs import (
    SourceSecurityJobs, SourceSecurityQueueBusy)
from chosenbbh.source_security_recheck_jobs import SourceSecurityRecheckJobs
from chosenbbh.scanner_submission_approval_store import (
    OfflineScannerSubmissionApprovalStore, ScannerSubmissionApprovalHeld)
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

    def test_owned_test_listing_requires_exact_runtime_owner(self):
        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            accounts = Accounts(engine)
            first_id = accounts.bootstrap_owner(
                "first@example.test", "controlled-first-password")
            accounts.bootstrap_owner(
                "second@example.test", "controlled-second-password")
            first_token = accounts.login(
                "first@example.test", "controlled-first-password")
            second_token = accounts.login(
                "second@example.test", "controlled-second-password")
            dispatcher = OwnedTestJobDispatcher(
                Path(directory).resolve() / "owned-runs",
                owner_id=first_id, adapters={})
            client = TestClient(create_api(engine, require_tls=False,
                owned_test_job_dispatcher=dispatcher))
            try:
                allowed = client.get("/owned-test-jobs", headers={
                    "Authorization": "Bearer " + first_token})
                denied = client.get("/owned-test-jobs", headers={
                    "Authorization": "Bearer " + second_token})
                self.assertEqual(allowed.status_code, 200, allowed.text)
                self.assertEqual(denied.status_code, 404, denied.text)
                with self.assertRaises(OwnedTestDispatchDenied):
                    dispatcher.latest_run_summaries(owner_id=
                        accounts.authenticate(second_token)["id"])
            finally:
                client.close()
                engine.dispose()

    def test_source_queue_coalesces_and_bounds_each_owner_fairly(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            research = root / "research"
            research.mkdir()
            for name in ("first", "first-next", "second"):
                (research / name).mkdir()
            engine = self._engine(directory)
            accounts = Accounts(engine)
            first_id = accounts.bootstrap_owner(
                "first@example.test", "controlled-first-password")
            second_id = accounts.bootstrap_owner(
                "second@example.test", "controlled-second-password")
            first = {"id": first_id, "role": "owner"}
            second = {"id": second_id, "role": "owner"}
            registry = SourceProjects(engine)

            def project(owner, path):
                return registry.create(owner, label=path,
                    relative_path=path,
                    authorization_reference="Owned queue fairness fixture")

            first_project = project(first, "first")
            first_next = project(first, "first-next")
            second_project = project(second, "second")
            queue = SourceSecurityJobs(engine, research,
                manifest_key="source-security-test-key-0000000000000001")
            first_job = queue.enqueue(first, first_project["id"])
            self.assertEqual(queue.enqueue(first, first_project["id"]), first_job)
            with self.assertRaises(SourceSecurityQueueBusy):
                queue.enqueue(first, first_next["id"])
            observed = []

            def bounded_scan(_root, relative_path, **_kwargs):
                observed.append(relative_path)
                return {"findings": [], "profile": "test"}

            with patch("chosenbbh.source_security_jobs.scan",
                       side_effect=bounded_scan):
                self.assertTrue(queue.run_once())
                second_job = queue.enqueue(second, second_project["id"])
                replacement = queue.enqueue(first, first_next["id"])
                self.assertNotEqual(replacement, first_job)
                self.assertTrue(queue.run_once())
            self.assertEqual(observed, ["first", "second"])
            self.assertEqual(queue.get(second, second_job)["state"], "succeeded")
            engine.dispose()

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

    def test_exhausted_source_cannot_consume_shared_login_capacity(self):
        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            accounts = Accounts(engine)
            with patch("chosenbbh.accounts.password_matches",
                       return_value=False) as matches, patch(
                       "chosenbbh.accounts.time.sleep"):
                for index in range(220):
                    with self.assertRaises(AccessDenied):
                        accounts.login(f"missing{index}@example.test",
                            "wrong-password-value", source="198.51.100.7")
            self.assertEqual(matches.call_count, 20)
            with engine.connect() as conn:
                self.assertIsNone(conn.execute(select(login_limits.c.key).where(
                    login_limits.c.key == digest(
                        "global-login-work"))).scalar_one_or_none())
            engine.dispose()

    def test_invalid_invitations_do_not_allocate_limiter_rows(self):
        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            accounts = Accounts(engine)
            for index in range(25):
                with self.assertRaises(AccessDenied):
                    accounts.register(f"invalid-invitation-{index:04d}-value",
                        "member@example.test", "controlled-member-password")
            with engine.connect() as conn:
                self.assertEqual(conn.execute(select(func.count()).select_from(
                    login_limits)).scalar_one(), 0)
            engine.dispose()

    def test_rotating_sources_cannot_bypass_account_login_limit(self):
        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            accounts = Accounts(engine)
            owner_id = accounts.bootstrap_owner(
                "target@example.test", "controlled-owner-password")
            with patch("chosenbbh.accounts.time.sleep") as delay:
                for index in range(15):
                    with self.assertRaises(AccessDenied):
                        accounts.login("target@example.test", "wrong-password-value",
                            source=f"198.51.100.{index + 1}")
                token = accounts.login("target@example.test",
                    "controlled-owner-password", source="203.0.113.99")
            self.assertEqual(accounts.authenticate(token)["id"], owner_id)
            account_digest = hashlib.sha256(
                b"account:target@example.test").hexdigest()
            with engine.connect() as conn:
                self.assertIsNone(conn.execute(select(login_limits.c.attempts).where(
                    login_limits.c.key == account_digest)).scalar_one_or_none())
            self.assertEqual(delay.call_count, 15)
            engine.dispose()

    def test_failed_login_timing_does_not_reveal_account_presence(self):
        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            accounts = Accounts(engine)
            accounts.bootstrap_owner(
                "active@example.test", "controlled-owner-password")
            inactive_id = accounts.bootstrap_owner(
                "inactive@example.test", "controlled-owner-password")
            with engine.begin() as conn:
                conn.execute(update(users).where(
                    users.c.id == inactive_id).values(active=False))

            observed = {}
            with patch("chosenbbh.accounts.password_matches",
                       return_value=False), patch(
                       "chosenbbh.accounts.time.monotonic",
                       return_value=100.0), patch(
                       "chosenbbh.accounts.time.sleep") as delay:
                for email in ("active@example.test", "inactive@example.test",
                              "missing@example.test"):
                    before = delay.call_count
                    for _ in range(3):
                        with self.assertRaises(AccessDenied):
                            accounts.login(email, "wrong-password-value",
                                source="198.51.100.18")
                    observed[email] = [call.args for call in
                        delay.call_args_list[before:]]

            self.assertEqual(observed["active@example.test"],
                             observed["inactive@example.test"])
            self.assertEqual(observed["active@example.test"],
                             observed["missing@example.test"])
            self.assertEqual(observed["active@example.test"],
                             [(1.0,), (1.0,), (1.0,)])
            engine.dispose()

    def test_rotating_real_sources_cannot_bypass_account_mfa_limit(self):
        from cryptography.fernet import Fernet

        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            accounts = Accounts(engine,
                mfa_key=Fernet.generate_key().decode(), require_mfa=True)
            owner_id = accounts.bootstrap_owner(
                "target@example.test", "controlled-owner-password")
            with engine.begin() as conn:
                conn.execute(insert(account_mfa).values(
                    user_id=owner_id, secret_ciphertext="unused-by-mocked-consumer",
                    enabled=True, enrollment_expires_at=0, last_step=-1))
            with patch("chosenbbh.accounts.password_matches",
                       return_value=True), patch.object(
                       accounts.mfa, "consume",
                       side_effect=AccessDenied("Invalid credentials")) as consume, patch(
                       "chosenbbh.accounts.time.sleep"):
                for index in range(8):
                    with self.assertRaises(AccessDenied):
                        accounts.login("target@example.test",
                            "controlled-owner-password", otp=f"{index:06d}",
                            source=f"198.51.100.{index + 1}")
            self.assertEqual(consume.call_count, 5)
            with engine.connect() as conn:
                self.assertEqual(conn.execute(select(
                    mfa_login_limits.c.attempts).where(
                        mfa_login_limits.c.user_id == owner_id)).scalar_one(), 5)
            with engine.begin() as conn:
                conn.execute(update(mfa_login_limits).where(
                    mfa_login_limits.c.user_id == owner_id).values(
                        window_start=int(time.time()) - 901))
            with patch("chosenbbh.accounts.password_matches",
                       return_value=True), patch.object(
                       accounts.mfa, "consume", return_value=True):
                token = accounts.login("target@example.test",
                    "controlled-owner-password", otp="123456",
                    source="203.0.113.77")
            self.assertEqual(accounts.authenticate(token)["id"], owner_id)
            with engine.connect() as conn:
                self.assertIsNone(conn.execute(select(
                    mfa_login_limits.c.user_id).where(
                        mfa_login_limits.c.user_id == owner_id)).scalar_one_or_none())
            engine.dispose()

    def test_attacker_keyed_limiter_evicts_without_global_login_outage(self):
        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            accounts = Accounts(engine)
            owner_id = accounts.bootstrap_owner(
                "owner@example.test", "controlled-owner-password")
            now = int(time.time())
            with engine.begin() as conn:
                conn.execute(insert(login_limits), [{
                    "key": hashlib.sha256(f"flood:{index}".encode()).hexdigest(),
                    "attempts": 1, "window_start": now,
                } for index in range(1000)])
            with patch("chosenbbh.accounts.password_matches", return_value=True):
                token = accounts.login("owner@example.test",
                    "controlled-owner-password", source="203.0.113.91")
            self.assertEqual(accounts.authenticate(token)["id"], owner_id)
            with engine.connect() as conn:
                self.assertLessEqual(conn.execute(select(func.count()).select_from(
                    login_limits)).scalar_one(), 1000)
                self.assertIsNotNone(conn.execute(select(login_limits.c.key).where(
                    login_limits.c.key == digest(
                        "source:203.0.113.91"))).scalar_one_or_none())
            engine.dispose()

    def test_rotating_sources_and_accounts_have_bounded_password_work_and_state(self):
        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            accounts = Accounts(engine)
            with patch("chosenbbh.accounts.password_matches",
                       return_value=False) as matches, patch(
                       "chosenbbh.accounts.time.sleep"):
                for index in range(220):
                    with self.assertRaises(AccessDenied):
                        accounts.login(f"missing{index}@example.test", "wrong-password-value",
                            source=f"198.51.{index // 250}.{index % 250 + 1}")
            self.assertEqual(matches.call_count, 220)
            with engine.connect() as conn:
                self.assertLessEqual(conn.execute(select(
                    func.count()).select_from(
                        login_limits)).scalar_one(), 440)
            engine.dispose()

    def test_existing_account_cannot_receive_reusable_registration_work(self):
        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            accounts = Accounts(engine)
            owner_id = accounts.bootstrap_owner(
                "owner@example.test", "controlled-owner-password")
            owner = {"id": owner_id, "role": "owner"}
            with self.assertRaises(AccessDenied):
                accounts.invite(owner, "owner@example.test", "reviewer")

            token = "controlled-invitation-token-for-regression"
            with engine.begin() as conn:
                conn.execute(insert(invitations).values(
                    digest=digest(token), email="owner@example.test",
                    role="reviewer", expires_at=int(time.time()) + 600,
                    consumed=False, created_by=owner_id))
            with patch("chosenbbh.accounts.password_hash") as password_work:
                with self.assertRaises(AccessDenied):
                    accounts.register(token, "owner@example.test",
                                      "controlled-reviewer-password")
                with self.assertRaises(AccessDenied):
                    accounts.register(token, "owner@example.test",
                                      "controlled-reviewer-password")
            password_work.assert_not_called()
            with engine.connect() as conn:
                self.assertTrue(conn.execute(select(invitations.c.consumed).where(
                    invitations.c.digest == digest(token))).scalar_one())
            engine.dispose()

    def test_submission_approval_session_binding_fails_after_logout(self):
        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            accounts = Accounts(engine)
            owner_id = accounts.bootstrap_owner(
                "owner@example.test", "controlled-owner-password")
            token = accounts.login("owner@example.test",
                                   "controlled-owner-password")
            actor = accounts.authenticate(token)
            store = object.__new__(OfflineScannerSubmissionApprovalStore)
            store.engine = engine
            current = datetime.now(timezone.utc)
            store._active_owner_session(owner_id, digest(token), current)
            accounts.logout(token, actor)
            with self.assertRaises(ScannerSubmissionApprovalHeld):
                store._active_owner_session(owner_id, digest(token), current)
            engine.dispose()

    def test_regular_file_replacement_with_fifo_never_blocks_capture(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "source.py"
            path.write_text("print('safe')\n")
            before = path.stat()
            path.unlink()
            os.mkfifo(path)
            descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                started = time.monotonic()
                with self.assertRaises(SourceSecurityFailed):
                    _read_regular(descriptor, path.name, before)
                self.assertLess(time.monotonic() - started, 1.0)
            finally:
                os.close(descriptor)

    def test_source_report_neutralizes_repository_controlled_markup(self):
        hostile = "<img src=x> [click](https://evil.invalid) `code`\x1b\u202e"
        report = {
            "title": "ChosenBBH source report", "project": hostile,
            "source_folder": hostile, "job_id": "job", "scan_state": "succeeded",
            "proof_state": "succeeded", "finding_count": 1,
            "source_manifest_hmac_sha256": "a" * 64,
            "scan_evidence_sha256": "b" * 64,
            "proof_evidence_sha256": "c" * 64,
            "limitations": [],
            "findings": [{"number": 1, "category": "source", "rule_id": "rule",
                "path": hostile, "line": 1, "proof_state": "reproduced"}],
        }
        document = source_markdown(report)
        self.assertNotIn("<img", document)
        self.assertNotIn("[click]", document)
        self.assertNotIn("`code`", document)
        self.assertIn("&#60;img", document)
        self.assertNotIn("\x1b", document)
        self.assertNotIn("\u202e", document)
        self.assertIn("&#27;", document)
        self.assertIn("&#8238;", document)

    def test_source_capture_rejects_control_characters_in_filenames(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            project.mkdir()
            (project / "unsafe\x1b.py").write_text("value = 1\n")
            with self.assertRaises(SourceSecurityFailed):
                scan(root, "project",
                     manifest_key='source-security-test-key-0000000000000001')

    def test_query_parameter_names_reject_invisible_control_characters(self):
        self.assertIsNone(_query_pairs("safe%1bname=value"))
        self.assertIsNone(_query_pairs("safe%E2%80%AEname=value"))
        self.assertEqual(_query_pairs("safe_name=value"), [("safe_name", "value")])

    def test_nuclei_never_launches_after_authorization_revocation(self):
        with TemporaryDirectory() as directory, patch(
                "chosenbbh.owned_web_nuclei.subprocess.Popen") as process:
            with self.assertRaises(OwnedWebNucleiDenied):
                run_nuclei(["/usr/bin/false"], Path(directory), timeout=1,
                           authorization_check=lambda: False)
            process.assert_not_called()

    def test_successful_login_preserves_other_failures_from_same_source(self):
        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            accounts = Accounts(engine)
            accounts.bootstrap_owner(
                "owner@example.test", "controlled-owner-password")
            source = "198.51.100.8"
            with patch("chosenbbh.accounts.password_matches",
                       side_effect=lambda password, _: password ==
                       "controlled-owner-password"):
                for index in range(3):
                    with self.assertRaises(AccessDenied):
                        accounts.login(f"missing{index}@example.test",
                            "wrong-password-value", source=source)
                accounts.login("owner@example.test",
                    "controlled-owner-password", source=source)
            source_digest = hashlib.sha256(
                ("source:" + source).encode()).hexdigest()
            with engine.connect() as conn:
                attempts = conn.execute(select(login_limits.c.attempts).where(
                    login_limits.c.key == source_digest)).scalar_one()
            self.assertEqual(attempts, 3)
            engine.dispose()

    def test_remote_failures_cannot_lock_owner_out_from_another_source(self):
        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            accounts = Accounts(engine)
            owner_id = accounts.bootstrap_owner(
                "owner@example.test", "controlled-owner-password")
            for _ in range(5):
                with self.assertRaises(AccessDenied):
                    accounts.login("owner@example.test", "wrong-password-value",
                                   source="198.51.100.7")
            token = accounts.login("owner@example.test",
                                   "controlled-owner-password",
                                   source="203.0.113.9")
            self.assertEqual(accounts.authenticate(token)["id"], owner_id)
            engine.dispose()

    def test_bandit_diagnostics_never_persist_source_literals(self):
        secret = "literal-password-from-source"
        output = json.dumps({"results": [{
            "filename": "sample.py", "line_number": 1, "test_id": "B105",
            "issue_text": "Possible hardcoded password: " + secret,
            "issue_severity": "LOW", "issue_confidence": "MEDIUM",
        }], "errors": [], "metrics": {"_totals": {}, "sample.py": {}}}).encode()
        with patch("chosenbbh.source_security_scan._run_bandit",
                   return_value=(1, output)):
            findings, status = _bandit({"sample.py": b"password = 'secret'\n"})
        self.assertEqual(status["status"], "completed")
        self.assertNotIn(secret, json.dumps(findings))
        self.assertIn("Bandit B105 reported", findings[0]["message"])

    def test_bandit_fails_closed_on_errors_or_missing_file_coverage(self):
        error_output = json.dumps({"results": [], "errors": [{"filename":
            "sample.py", "reason": "syntax"}], "metrics": {"_totals": {}}}).encode()
        with patch("chosenbbh.source_security_scan._run_bandit",
                   return_value=(1, error_output)):
            findings, status = _bandit({"sample.py": b"not python !!!\n"})
        self.assertEqual(findings, [])
        self.assertEqual(status["status"], "failed")

        incomplete = json.dumps({"results": [], "errors": [],
            "metrics": {"_totals": {}, "first.py": {}}}).encode()
        with patch("chosenbbh.source_security_scan._run_bandit",
                   return_value=(0, incomplete)):
            findings, status = _bandit({"first.py": b"pass\n",
                                        "second.py": b"pass\n"})
        self.assertEqual(findings, [])
        self.assertEqual(status["status"], "failed")

    def test_legacy_source_commitments_and_anchors_hide_literals(self):
        import ast
        from chosenbbh.research import source_commitment, redacted_finding_anchor

        with patch.dict(os.environ, {"CHOSENBBH_SOURCE_MANIFEST_KEY":
                "first-private-source-manifest-key-00000001"}, clear=False):
            first = source_commitment(b"password = 'guess-one'\n")
        with patch.dict(os.environ, {"CHOSENBBH_SOURCE_MANIFEST_KEY":
                "second-private-source-manifest-key-0000002"}, clear=False):
            second = source_commitment(b"password = 'guess-one'\n")
        self.assertNotEqual(first, second)
        self.assertNotEqual(first, hashlib.sha256(
            b"password = 'guess-one'\n").hexdigest())

        first_statement = ast.parse("password = 'guess-one'").body[0]
        second_statement = ast.parse("password = 'guess-two'").body[0]
        _, first_anchor = redacted_finding_anchor([], first_statement, "B105", 1)
        _, second_anchor = redacted_finding_anchor([], second_statement, "B105", 1)
        self.assertEqual(first_anchor, second_anchor)

    def test_source_line_hash_does_not_change_with_secret_literal(self):
        from chosenbbh.source_security_scan import _fixed_checks
        first = _fixed_checks({
            'settings.py': b"api_key = 'predictable-secret-one'\n"})
        second = _fixed_checks({
            'settings.py': b"api_key = 'predictable-secret-two'\n"})
        self.assertEqual(first[0]['evidence_sha256'], second[0]['evidence_sha256'])
        self.assertEqual(first[0]['id'], second[0]['id'])

    def test_javascript_dependency_finding_does_not_disclose_manifest_text(self):
        from chosenbbh.source_security_scan import _fixed_checks

        private_name = 'private-customer-project-name'
        private_version = 'git+https://private.example.test/repository'
        findings = _fixed_checks({'package.json': json.dumps({
            'dependencies': {private_name: private_version},
        }).encode()})
        encoded = json.dumps(findings)
        self.assertEqual(findings[0]['rule_id'],
                         'dependency.javascript_unpinned')
        self.assertNotIn(private_name, encoded)
        self.assertNotIn(private_version, encoded)
        self.assertEqual(findings[0]['message'],
                         'A JavaScript dependency is not pinned exactly.')

    def test_each_owner_must_clear_its_own_global_stop(self):
        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            owners = [
                {'id': '00000000-0000-0000-0000-000000000011', 'role': 'owner'},
                {'id': '00000000-0000-0000-0000-000000000012', 'role': 'owner'},
            ]
            with engine.begin() as conn:
                for actor in owners:
                    conn.execute(insert(users).values(
                        id=actor['id'], email=actor['id'] + '@example.test',
                        password_hash='disabled-test-principal', role='owner', active=True))
            queue = ResearchQueue(engine)
            queue.emergency_stop(owners[0], True)
            queue.emergency_stop(owners[1], True)
            queue.emergency_stop(owners[0], False)
            with engine.connect() as conn:
                self.assertTrue(conn.execute(select(
                    system_controls.c.emergency_stopped)).scalar_one())
                self.assertEqual(conn.execute(select(
                    emergency_stop_locks.c.owner_id)).scalars().all(),
                    [owners[1]['id']])
            queue.emergency_stop(owners[1], False)
            with engine.connect() as conn:
                self.assertFalse(conn.execute(select(
                    system_controls.c.emergency_stopped)).scalar_one())
            engine.dispose()

    def test_record_grants_are_limited_to_exact_team_membership(self):
        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            accounts = Accounts(engine)
            first_id = accounts.bootstrap_owner(
                'first@example.test', 'controlled-password')
            second_id = accounts.bootstrap_owner(
                'second@example.test', 'controlled-password')
            first = {'id': first_id, 'email': 'first@example.test', 'role': 'owner'}
            invitation = accounts.invite(first, 'member@example.test', 'researcher')
            member_id = accounts.register(invitation, 'member@example.test',
                                          'controlled-member-password')
            store = ControlStore(engine)
            record_id = store.record(
                first_id, 'program', 'finding', {'title': 'bounded'})
            store.grant(first, record_id, member_id)
            with self.assertRaises(AccessDenied):
                store.grant(first, record_id, second_id)
            engine.dispose()

    def test_revoked_team_member_cannot_finish_record_reads(self):
        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            accounts = Accounts(engine)
            owner_id = accounts.bootstrap_owner(
                'owner@example.test', 'controlled-owner-password')
            owner = {'id': owner_id, 'email': 'owner@example.test', 'role': 'owner'}
            invitation = accounts.invite(
                owner, 'member@example.test', 'researcher')
            member_id = accounts.register(
                invitation, 'member@example.test', 'controlled-member-password')
            member = {'id': member_id, 'email': 'member@example.test',
                      'role': 'researcher'}
            store = ControlStore(engine)
            record_id = store.record(
                owner_id, 'program', 'finding', {'title': 'private evidence'})
            store.grant(owner, record_id, member_id)
            self.assertEqual(store.get_record(member, record_id)['id'], record_id)
            member_record_id = store.record(
                member_id, 'program', 'finding', {'title': 'member evidence'})
            self.assertEqual(store.list_grants(member, member_record_id), [])
            accounts.revoke_invitation(owner, digest(invitation))
            with self.assertRaises(AccessDenied):
                store.get_record(member, record_id)
            with self.assertRaises(AccessDenied):
                store.list_grants(member, member_record_id)
            with self.assertRaises(AccessDenied):
                store.revoke(member, member_record_id, owner_id)
            engine.dispose()

    def test_revoking_target_cancels_jobs_and_request_callbacks(self):
        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            owner_id = '00000000-0000-0000-0000-000000000011'
            owner = {'id': owner_id, 'role': 'owner'}
            with engine.begin() as conn:
                conn.execute(insert(users).values(id=owner_id,
                    email='owner@example.test', password_hash='disabled',
                    role='owner', active=True))
            targets = AuthorizedTargets(engine)
            target = targets.create_private(owner, label='fixture',
                origin='http://127.0.0.1:9',
                authorization_reference='owned fixture')
            job_id = OwnedWebProbeJobs(engine).enqueue(owner, target['id'])
            with engine.begin() as conn:
                conn.execute(update(owned_web_probe_jobs).where(
                    owned_web_probe_jobs.c.id == job_id).values(
                    state='running', lease_token='x', lease_until=9999999999))
                conn.execute(insert(owned_web_recheck_jobs).values(
                    scan_job_id=job_id, state='queued', attempts=0, created_at=1))
            targets.revoke(owner, target['id'])
            with engine.connect() as conn:
                self.assertEqual(conn.execute(select(
                    owned_web_probe_jobs.c.state).where(
                    owned_web_probe_jobs.c.id == job_id)).scalar_one(), 'cancelled')
                self.assertEqual(conn.execute(select(
                    owned_web_recheck_jobs.c.state).where(
                    owned_web_recheck_jobs.c.scan_job_id == job_id)).scalar_one(),
                    'cancelled')
            with self.assertRaises(PermissionError):
                web_scan('http://127.0.0.1:9',
                    allowed_origin='http://127.0.0.1:9',
                    authorization_check=lambda: False)
            with self.assertRaises(PermissionError):
                web_recheck('http://127.0.0.1:9', {
                    'origin': 'http://127.0.0.1:9', 'findings': []},
                    allowed_origin='http://127.0.0.1:9',
                    authorization_check=lambda: False)
            engine.dispose()

    def test_bandit_uses_files_and_source_workers_have_memory_limits(self):
        root = Path(__file__).resolve().parents[1]
        scanner = (root / 'chosenbbh/source_security_scan.py').read_text()
        research = (root / 'chosenbbh/research.py').read_text()
        compose = (root / 'deployment/compose.standalone.yml').read_text()
        self.assertIn('tempfile.TemporaryFile()', scanner)
        self.assertNotIn('stdout=subprocess.PIPE', scanner)
        self.assertIn('tempfile.TemporaryFile()', research)
        self.assertNotIn('capture_output=True', research)
        self.assertNotIn('stdout=subprocess.PIPE', research)
        self.assertGreaterEqual(compose.count('mem_limit: 1g'), 3)

    def test_legacy_source_capture_rejects_hardlinks(self):
        from chosenbbh.policy import PolicyDenied
        from chosenbbh.research import capture_repository

        with TemporaryDirectory() as directory:
            parent = Path(directory)
            root = parent / "approved"
            root.mkdir()
            outside = parent / "neighbor.py"
            outside.write_text("secret = 'outside-approved-root'\n")
            os.link(outside, root / "linked.py")
            grant = RepositoryGrant("owner", "program", root, "owned fixture",
                datetime.now(timezone.utc) + timedelta(minutes=5), True)
            with self.assertRaises(PolicyDenied):
                capture_repository(grant, "owner", "program")

    def test_tracked_web_source_capture_rejects_hardlinks(self):
        from chosenbbh.tool_adapters.web_source_demo import (
            WebSourceDemoFailed, _source_files)

        with TemporaryDirectory() as directory:
            parent = Path(directory)
            root = parent / "repository"
            root.mkdir()
            subprocess.run(["/usr/bin/git", "-C", str(root), "init", "-q"],
                           check=True)
            outside = parent / "neighbor.ts"
            outside.write_text("const privateValue = 'outside';\n")
            os.link(outside, root / "linked.ts")
            subprocess.run(["/usr/bin/git", "-C", str(root), "add", "linked.ts"],
                           check=True)
            with self.assertRaises(WebSourceDemoFailed):
                _source_files(root, None)

    def test_git_verification_disables_checkout_fsmonitor_commands(self):
        from chosenbbh.bounty_lab_feed import (
            DemoProgram, ORIGIN, verify_checkout)

        with TemporaryDirectory() as directory:
            parent = Path(directory).resolve()
            repository = parent / "repository"
            repository.mkdir()
            subprocess.run(["/usr/bin/git", "-C", str(repository), "init", "-q"],
                           check=True)
            subprocess.run(["/usr/bin/git", "-C", str(repository), "config",
                            "user.email", "fixture@example.test"], check=True)
            subprocess.run(["/usr/bin/git", "-C", str(repository), "config",
                            "user.name", "Fixture"], check=True)
            source = repository / "sample.py"
            source.write_text("print('owned fixture')\n")
            subprocess.run(["/usr/bin/git", "-C", str(repository), "add",
                            "sample.py"], check=True)
            subprocess.run(["/usr/bin/git", "-C", str(repository), "commit",
                            "-qm", "fixture"], check=True)
            subprocess.run(["/usr/bin/git", "-C", str(repository), "remote",
                            "add", "origin", ORIGIN], check=True)
            commit = subprocess.run(["/usr/bin/git", "-C", str(repository),
                "rev-parse", "HEAD"], check=True, capture_output=True,
                text=True).stdout.strip()
            marker = parent / "fsmonitor-executed"
            monitor = parent / "hostile-fsmonitor"
            monitor.write_text("#!/bin/sh\ntouch " + str(marker) + "\nexit 0\n")
            monitor.chmod(0o700)
            subprocess.run(["/usr/bin/git", "-C", str(repository), "config",
                            "core.fsmonitor", str(monitor)], check=True)
            current = datetime.now(timezone.utc)
            program = DemoProgram("owned-fixture", "a" * 64, repository,
                commit, current + timedelta(hours=2),
                current + timedelta(hours=1), 30, 4096, 10, 4096)
            self.assertEqual(verify_checkout(program),
                             (1, len(source.read_bytes())))
            self.assertFalse(marker.exists())
            dispatcher = (Path(__file__).resolve().parents[1]
                          / "chosenbbh/owned_test_dispatch.py").read_text()
            self.assertIn('"core.fsmonitor=false"', dispatcher)

    def test_source_capture_bounds_entries_before_materializing_them(self):
        from chosenbbh.source_security_scan import _capture as source_capture
        from chosenbbh.tool_adapters.general_semgrep_runtime import (
            _capture as semgrep_capture, GeneralSemgrepFailed)
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for index in range(3):
                (root / f"file{index}.py").write_text("print('bounded')\n")
            descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with patch("chosenbbh.source_security_scan.MAX_ENTRIES", 2):
                    with self.assertRaises(SourceSecurityFailed):
                        source_capture(descriptor)
            finally:
                os.close(descriptor)
            with patch(
                    "chosenbbh.tool_adapters.general_semgrep_runtime.MAX_ENTRIES", 2):
                with self.assertRaises(GeneralSemgrepFailed):
                    semgrep_capture(root, None)

    def test_source_snapshot_authenticator_requires_a_private_key(self):
        from chosenbbh.source_security_scan import _manifest_authenticator

        captured = {"app.py": b"TOKEN = 'guessable-fixture'\n"}
        first = _manifest_authenticator(captured,
            "source-manifest-first-key-000000000000001")
        second = _manifest_authenticator(captured,
            "source-manifest-second-key-00000000000001")
        self.assertNotEqual(first, second)
        self.assertRegex(first, r"^[0-9a-f]{64}$")

    def test_spending_and_repository_authority_stay_inside_active_team(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            engine = self._engine(directory)
            accounts = Accounts(engine)
            first_id = accounts.bootstrap_owner(
                'first@example.test', 'controlled-password')
            second_id = accounts.bootstrap_owner(
                'second@example.test', 'controlled-password')
            first = {'id': first_id, 'email': 'first@example.test', 'role': 'owner'}
            invitation = accounts.invite(first, 'member@example.test', 'researcher')
            member_id = accounts.register(invitation, 'member@example.test',
                                          'controlled-member-password')
            spending = Spending(engine)
            expiry = datetime.now(timezone.utc) + timedelta(days=1)
            spending.approve(first_id, member_id, program_id='owned-program',
                provider='local', model='bounded', policy_reference='approved',
                limit_microunits=1000, expires_at=expiry, request_key='team-budget')
            with self.assertRaises(AccessDenied):
                spending.approve(first_id, second_id, program_id='other-team',
                    provider='local', model='bounded', policy_reference='denied',
                    limit_microunits=1000, expires_at=expiry,
                    request_key='cross-team-budget')

            project = root / 'project'
            project.mkdir()
            (project / 'app.py').write_text('print("bounded")\n')
            queue = ResearchQueue(engine)
            authorization_id = queue.approve_repository(first_id,
                RepositoryGrant(owner_id=first_id, program_id='owned-program',
                    root=project, policy_reference='owner approved source',
                    expires_at=expiry, approved=True))
            with engine.begin() as conn:
                conn.execute(update(users).where(users.c.id == first_id).values(
                    active=False))
            with self.assertRaises(AccessDenied):
                queue.enqueue(first, authorization_id, 'inactive-authority')
            engine.dispose()

    def test_web_probe_stops_when_emergency_state_changes_mid_run(self):
        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            owner_id = '00000000-0000-0000-0000-000000000011'
            owner = {'id': owner_id, 'role': 'owner'}
            with engine.begin() as conn:
                conn.execute(insert(users).values(id=owner_id,
                    email='owner@example.test', password_hash='disabled',
                    role='owner', active=True))
            target_store = AuthorizedTargets(engine)
            target = target_store.create_private(owner, label='fixture',
                origin='http://127.0.0.1:9',
                authorization_reference='owned fixture')
            worker = OwnedWebProbeJobs(engine)
            job_id = worker.enqueue(owner, target['id'])

            def stop_during_scan(*args, authorization_check=None, **kwargs):
                self.assertTrue(authorization_check())
                with engine.begin() as conn:
                    conn.execute(update(system_controls).where(
                        system_controls.c.id == 'global').values(
                        emergency_stopped=True))
                self.assertFalse(authorization_check())
                raise PermissionError('stopped')

            with patch('chosenbbh.owned_web_probe_jobs.scan',
                       side_effect=stop_during_scan), patch(
                       'chosenbbh.owned_web_probe_jobs.nuclei_enabled',
                       return_value=False):
                self.assertTrue(worker.run_once())
            with engine.connect() as conn:
                row = conn.execute(select(owned_web_probe_jobs.c.state,
                    owned_web_probe_jobs.c.error_code).where(
                    owned_web_probe_jobs.c.id == job_id)).one()
            self.assertEqual(tuple(row), ('cancelled', 'emergency_stop'))
            engine.dispose()

    def test_web_probe_discards_result_when_authorization_expires_mid_run(self):
        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            owner_id = '00000000-0000-0000-0000-000000000012'
            owner = {'id': owner_id, 'role': 'owner'}
            with engine.begin() as conn:
                conn.execute(insert(users).values(id=owner_id,
                    email='owner2@example.test', password_hash='disabled',
                    role='owner', active=True))
            target_store = AuthorizedTargets(engine)
            target = target_store.create_private(owner, label='expiring fixture',
                origin='http://127.0.0.1:9',
                authorization_reference='owned fixture')
            worker = OwnedWebProbeJobs(engine)
            job_id = worker.enqueue(owner, target['id'])

            def expire_during_scan(*args, authorization_check=None, **kwargs):
                self.assertTrue(authorization_check())
                now = int(time.time())
                with engine.begin() as conn:
                    conn.execute(update(target_authorization_expiries).where(
                        target_authorization_expiries.c.target_id == target['id']
                    ).values(expires_at=now, renewed_at=now - 1))
                self.assertFalse(authorization_check())
                return {'origin': target['origin'], 'findings': []}

            with patch('chosenbbh.owned_web_probe_jobs.scan',
                       side_effect=expire_during_scan), patch(
                       'chosenbbh.owned_web_probe_jobs.nuclei_enabled',
                       return_value=False):
                self.assertTrue(worker.run_once())
            with engine.connect() as conn:
                row = conn.execute(select(owned_web_probe_jobs.c.state,
                    owned_web_probe_jobs.c.result,
                    owned_web_probe_jobs.c.error_code).where(
                    owned_web_probe_jobs.c.id == job_id)).one()
            self.assertEqual(tuple(row), ('cancelled', None,
                'authorization_revoked'))
            engine.dispose()

    def test_source_revocation_stops_running_scan_without_saving_result(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            research = root / 'research'
            (research / 'project').mkdir(parents=True)
            (research / 'project/app.py').write_text('print("bounded")\n')
            engine = self._engine(directory)
            accounts = Accounts(engine)
            owner_id = accounts.bootstrap_owner(
                'owner@example.test', 'controlled-owner-password')
            owner = {'id': owner_id, 'email': 'owner@example.test',
                     'role': 'owner'}
            project_store = SourceProjects(engine)
            project = project_store.create(owner, label='Owned source',
                relative_path='project',
                authorization_reference='Owner-controlled test source')
            worker = SourceSecurityJobs(engine, research,
                manifest_key='source-security-test-key-0000000000000001')
            job_id = worker.enqueue(owner, project['id'])

            def revoke_during_scan(*args, authorization_check=None, **kwargs):
                self.assertTrue(authorization_check())
                project_store.revoke(owner, project['id'])
                self.assertFalse(authorization_check())
                raise PermissionError('revoked')

            with patch('chosenbbh.source_security_jobs.scan',
                       side_effect=revoke_during_scan):
                self.assertTrue(worker.run_once())
            with engine.connect() as conn:
                row = conn.execute(select(source_security_jobs.c.state,
                    source_security_jobs.c.result,
                    source_security_jobs.c.error_code).where(
                    source_security_jobs.c.id == job_id)).one()
                proof = conn.execute(select(
                    source_security_recheck_jobs.c.scan_job_id).where(
                    source_security_recheck_jobs.c.scan_job_id == job_id)).first()
            self.assertEqual(tuple(row),
                             ('cancelled', None, 'authorization_missing'))
            self.assertIsNone(proof)
            engine.dispose()

    def test_emergency_stop_cancels_running_source_recheck(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            research = root / 'research'
            research.mkdir()
            engine = self._engine(directory)
            accounts = Accounts(engine)
            owner_id = accounts.bootstrap_owner(
                'owner@example.test', 'controlled-owner-password')
            owner = {'id': owner_id, 'email': 'owner@example.test',
                     'role': 'owner'}
            project = SourceProjects(engine).create(owner,
                label='Owned source', relative_path='project',
                authorization_reference='Owner-controlled test source')
            job_id = '00000000-0000-0000-0000-000000000099'
            with engine.begin() as conn:
                conn.execute(insert(source_security_jobs).values(
                    id=job_id, owner_id=owner_id, project_id=project['id'],
                    state='succeeded', attempts=1, created_at=1,
                    started_at=1, finished_at=2, result={'saved': True}))
                conn.execute(insert(source_security_recheck_jobs).values(
                    scan_job_id=job_id, state='queued', attempts=0,
                    created_at=3))
            worker = SourceSecurityRecheckJobs(engine, research,
                manifest_key='source-security-test-key-0000000000000001')

            def stop_during_recheck(*args, authorization_check=None, **kwargs):
                self.assertTrue(authorization_check())
                ResearchQueue(engine).emergency_stop(owner, True)
                self.assertFalse(authorization_check())
                raise PermissionError('stopped')

            with patch('chosenbbh.source_security_recheck_jobs.recheck',
                       side_effect=stop_during_recheck):
                self.assertTrue(worker.run_once())
            with engine.connect() as conn:
                row = conn.execute(select(
                    source_security_recheck_jobs.c.state,
                    source_security_recheck_jobs.c.result,
                    source_security_recheck_jobs.c.error_code).where(
                    source_security_recheck_jobs.c.scan_job_id == job_id)).one()
            self.assertEqual(tuple(row),
                             ('cancelled', None, 'emergency_stop'))
            engine.dispose()

    def test_failed_owned_web_recheck_commits_terminal_state(self):
        with TemporaryDirectory() as directory:
            engine = self._engine(directory)
            accounts = Accounts(engine)
            owner_id = accounts.bootstrap_owner(
                'owner@example.test', 'controlled-owner-password')
            owner = {'id': owner_id, 'email': 'owner@example.test',
                     'role': 'owner'}
            target = AuthorizedTargets(engine).create_private(owner,
                label='Owned fixture', origin='http://127.0.0.1:9',
                authorization_reference='Owner-controlled test target')
            job_id = '00000000-0000-0000-0000-000000000097'
            with engine.begin() as conn:
                conn.execute(insert(owned_web_probe_jobs).values(
                    id=job_id, owner_id=owner_id, origin=target['origin'],
                    state='succeeded', attempts=1, created_at=1,
                    started_at=1, finished_at=2, request_budget=40,
                    result={'requests': 1, 'findings': []}))
                conn.execute(insert(owned_web_recheck_jobs).values(
                    scan_job_id=job_id, state='queued', attempts=0,
                    created_at=3))
            with patch('chosenbbh.owned_web_recheck_jobs.recheck',
                       side_effect=RuntimeError('controlled failure')):
                self.assertTrue(OwnedWebRecheckJobs(engine).run_once())
            with engine.connect() as conn:
                row = conn.execute(select(owned_web_recheck_jobs.c.state,
                    owned_web_recheck_jobs.c.result,
                    owned_web_recheck_jobs.c.error_code).where(
                    owned_web_recheck_jobs.c.scan_job_id == job_id)).one()
            self.assertEqual(tuple(row),
                             ('failed', None, 'recheck_failed'))
            engine.dispose()

    def test_failed_source_recheck_commits_terminal_state(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            research = root / 'research'
            (research / 'project').mkdir(parents=True)
            engine = self._engine(directory)
            accounts = Accounts(engine)
            owner_id = accounts.bootstrap_owner(
                'owner@example.test', 'controlled-owner-password')
            owner = {'id': owner_id, 'email': 'owner@example.test',
                     'role': 'owner'}
            project = SourceProjects(engine).create(owner,
                label='Owned source', relative_path='project',
                authorization_reference='Owner-controlled test source')
            job_id = '00000000-0000-0000-0000-000000000098'
            with engine.begin() as conn:
                conn.execute(insert(source_security_jobs).values(
                    id=job_id, owner_id=owner_id, project_id=project['id'],
                    state='succeeded', attempts=1, created_at=1,
                    started_at=1, finished_at=2, result={'saved': True}))
                conn.execute(insert(source_security_recheck_jobs).values(
                    scan_job_id=job_id, state='queued', attempts=0,
                    created_at=3))
            with patch('chosenbbh.source_security_recheck_jobs.recheck',
                       side_effect=RuntimeError('controlled failure')):
                self.assertTrue(SourceSecurityRecheckJobs(
                    engine, research,
                    manifest_key='source-security-test-key-0000000000000001').run_once())
            with engine.connect() as conn:
                row = conn.execute(select(
                    source_security_recheck_jobs.c.state,
                    source_security_recheck_jobs.c.result,
                    source_security_recheck_jobs.c.error_code).where(
                    source_security_recheck_jobs.c.scan_job_id == job_id)).one()
            self.assertEqual(tuple(row),
                             ('failed', None, 'source_recheck_failed'))
            engine.dispose()

    def test_owned_web_request_deadline_includes_response_headers(self):
        from chosenbbh.bounded_http import request

        class SlowHeader(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.recv(4096)
                self.request.sendall(b'HTTP/1.1 200 OK\r\nX-Slow: ')
                for _ in range(30):
                    try:
                        self.request.sendall(b'x')
                    except OSError:
                        break
                    time.sleep(0.05)

        server = socketserver.ThreadingTCPServer(('127.0.0.1', 0), SlowHeader)
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        started = time.monotonic()
        try:
            with self.assertRaises(TimeoutError):
                request('http://127.0.0.1:' + str(server.server_address[1]),
                    user_agent='ChosenBBH-Test/1', deadline_seconds=0.2)
            self.assertLess(time.monotonic() - started, 1.5)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(1)

    def test_owned_web_request_rejects_oversized_header_sets(self):
        from chosenbbh.bounded_http import request

        class TooManyHeaders(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.recv(4096)
                lines = [b"HTTP/1.1 200 OK"]
                lines.extend(f"X-Test-{index}: value".encode()
                             for index in range(40))
                self.request.sendall(b"\r\n".join(lines)
                                     + b"\r\nContent-Length: 0\r\n\r\n")

        server = socketserver.ThreadingTCPServer(('127.0.0.1', 0),
                                                 TooManyHeaders)
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with self.assertRaises(OSError):
                request('http://127.0.0.1:' + str(server.server_address[1]),
                    user_agent='ChosenBBH-Test/1')
        finally:
            server.shutdown()
            server.server_close()
            thread.join(1)

    def test_production_installer_and_server_require_mfa(self):
        from chosenbbh.server import create_app

        root = Path(__file__).resolve().parents[1]
        installer = (root / 'install.sh').read_text()
        dockerfile = (root / 'deployment/Dockerfile').read_text()
        production_lock = (root / 'requirements-production.lock').read_text()
        self.assertIn('CHOSENBBH_REQUIRE_MFA=true', installer)
        self.assertNotIn('CHOSENBBH_REQUIRE_MFA=false', installer)
        self.assertIn('CHOSENBBH_MFA_ENCRYPTION_KEY=$mfa_key', installer)
        self.assertIn('COPY requirements-production.lock ./', dockerfile)
        self.assertIn('--require-hashes', dockerfile)
        self.assertNotIn('--upgrade pip', dockerfile)
        self.assertGreater(production_lock.count('--hash=sha256:'), 40)
        with patch.dict(os.environ, {
                'CHOSENBBH_DATABASE_URL': 'postgresql://unused',
                'CHOSENBBH_ENV': 'production',
                'CHOSENBBH_REQUIRE_MFA': 'false'}, clear=True):
            with self.assertRaisesRegex(RuntimeError,
                                        'Production requires multi-factor'):
                create_app()

    def test_installer_rejects_a_prepopulated_symlink_home(self):
        root = Path(__file__).resolve().parents[1]
        with TemporaryDirectory() as directory:
            temporary = Path(directory).resolve()
            fake_bin = temporary / 'bin'
            fake_bin.mkdir()
            docker = fake_bin / 'docker'
            docker.write_text('#!/usr/bin/env bash\nexit 0\n')
            docker.chmod(0o700)
            stat_tool = fake_bin / 'stat'
            stat_tool.write_text(
                '#!/usr/bin/env python3\n'
                'import os, stat, sys\n'
                'value = os.stat(sys.argv[-1], follow_symlinks=False)\n'
                'if sys.argv[2] == "%u": print(value.st_uid)\n'
                'elif sys.argv[2] == "%a": print(oct(stat.S_IMODE(value.st_mode))[2:])\n'
                'else: print(value.st_nlink)\n')
            stat_tool.chmod(0o700)
            outside = temporary / 'outside'
            outside.mkdir()
            home = temporary / 'home'
            home.mkdir(mode=0o700)
            (home / 'private').symlink_to(outside, target_is_directory=True)
            environment = os.environ.copy()
            environment['PATH'] = str(fake_bin) + os.pathsep + environment['PATH']
            environment['CHOSENBBH_VERIFIED_RELEASE_COMMIT'] = subprocess.run(
                ['git', '-C', str(root), 'rev-parse', 'HEAD'], check=True,
                text=True, capture_output=True).stdout.strip()
            result = subprocess.run([
                '/bin/bash', str(root / 'install.sh'),
                '--domain', 'chosenbbh.example.test',
                '--email', 'owner@example.test', '--home', str(home),
            ], input='controlled-owner-password\ncontrolled-owner-password\n',
                text=True, capture_output=True, env=environment, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertRegex(result.stderr,
                'Refusing a pre-populated --home|Installation path ancestors must be trusted')
            self.assertEqual(list(outside.iterdir()), [])

    def test_semgrep_capture_rejects_parent_directory_swap(self):
        from chosenbbh.tool_adapters.general_semgrep_runtime import (
            _capture as semgrep_capture, GeneralSemgrepFailed)
        with TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / 'root'
            child = root / 'child'
            outside = base / 'outside'
            child.mkdir(parents=True)
            outside.mkdir()
            (child / 'safe.py').write_text('print("safe")\n')
            (outside / 'secret.py').write_text('print("outside")\n')
            original_open = os.open
            swapped = False

            def racing_open(path, flags, *args, **kwargs):
                nonlocal swapped
                if path == 'child' and kwargs.get('dir_fd') is not None and not swapped:
                    swapped = True
                    child.rename(root / 'old-child')
                    child.symlink_to(outside, target_is_directory=True)
                return original_open(path, flags, *args, **kwargs)

            with patch('chosenbbh.tool_adapters.general_semgrep_runtime.os.open',
                       side_effect=racing_open):
                with self.assertRaises(GeneralSemgrepFailed):
                    semgrep_capture(root, None)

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
                    scan(root, "project",
                         manifest_key='source-security-test-key-0000000000000001')

    def test_markdown_report_neutralizes_target_controlled_markup(self):
        hostile = ("q`) <img src=https://evil.invalid/x> "
                   "![x](https://evil.invalid/y)\x1b\u202e")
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
        self.assertNotIn("\x1b", document)
        self.assertNotIn("\u202e", document)
        self.assertIn("&#27;", document)
        self.assertIn("&#8238;", document)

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
        self.assertIn('secure_directory "$source_root/releases"', bootstrap)
        self.assertIn('secure_path_ancestors "$source_root"', bootstrap)
        self.assertIn('secure_path_ancestors "$runtime_home"', bootstrap)
        self.assertIn('require_normal_absolute_path "$source_root"', bootstrap)
        self.assertIn('require_normal_absolute_path "$runtime_home"', bootstrap)
        self.assertIn('"$owner" != "$current_uid" && "$owner" != "0"', bootstrap)
        self.assertIn('(8#$mode & 0022)', bootstrap)
        self.assertIn("git -C \"$release\" diff --quiet", bootstrap)
        self.assertLess(bootstrap.index('secure_path_ancestors "$source_root"'),
                        bootstrap.index('mkdir -p "$source_root/releases"'))
        dockerfile = (root / "deployment/Dockerfile").read_text()
        self.assertIn("https://deb.debian.org", dockerfile)
        self.assertNotIn("RUN apt-get update", dockerfile)
        self.assertIn("RUN chmod -R a=rX /app/chosenbbh", dockerfile)
        self.assertLess(dockerfile.index("RUN chmod -R a=rX /app/chosenbbh"),
                        dockerfile.index("USER 10001:10001"))
        installer = (root / "install.sh").read_text()
        self.assertIn('secure_path_ancestors "$root"', installer)
        self.assertIn('secure_path_ancestors "$home"', installer)
        self.assertIn('require_normal_absolute_path "$home"', installer)
        self.assertIn('"$owner" != "$current_uid" && "$owner" != "0"', installer)
        self.assertIn('(8#$mode & 0022)', installer)
        self.assertIn('require_safe_file_or_missing "$postgres_password_file" 10001', installer)
        self.assertIn('prepare_container_secret "$postgres_password_file"', installer)
        self.assertIn('prepare_container_secret "$owner_password_file"', installer)
        self.assertIn('--cap-drop ALL --cap-add CHOWN', installer)
        self.assertIn('--network none', installer)
        self.assertIn('--read-only', installer)
        self.assertIn('[[ "$details" == "10001 10001 400" ]]', installer)
        self.assertIn('chmod 755 "$research"', installer)
        self.assertLess(installer.index('secure_directory "$home"'),
                        installer.index('chmod 755 "$research"'))
        self.assertTrue((root / "chosenbbh/worker.py").is_file())
        compose = (root / "deployment/compose.standalone.yml").read_text()
        self.assertIn('command: ["python", "-m", "chosenbbh.worker"]', compose)
        self.assertIn('mv -- "$release" "$previous"', bootstrap)
        self.assertIn('mv -- "$temporary" "$release"', bootstrap)
        self.assertIn('CHOSENBBH_VERIFIED_RELEASE_COMMIT="$commit"', bootstrap)


if __name__ == "__main__":
    unittest.main()
