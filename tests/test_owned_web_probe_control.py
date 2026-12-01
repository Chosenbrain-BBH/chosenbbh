import io
import json
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from sqlalchemy import insert, select

from chosenbbh.authorized_targets import AuthorizedTargets
from chosenbbh.database import (
    initialize_database,
    make_engine,
    owned_web_probe_jobs,
    users,
)
from chosenbbh.owned_web_probe_control import main


class OwnedWebProbeControlTest(TestCase):
    def invoke(self, action, *arguments):
        output = io.StringIO()
        with patch.object(sys, "argv", ["chosenbbh-probe", action, *arguments]):
            with redirect_stdout(output):
                main()
        return output.getvalue()

    def test_one_active_owner_binds_start_status_dashboard_and_report(self):
        with TemporaryDirectory() as directory:
            url = "sqlite:///" + str(Path(directory) / "operator.db")
            engine = make_engine(url)
            initialize_database(engine)
            owner = "00000000-0000-0000-0000-000000000011"
            other = "00000000-0000-0000-0000-000000000012"
            with engine.begin() as conn:
                for identifier in (owner, other):
                    conn.execute(insert(users).values(
                        id=identifier,
                        email=identifier + "@example.test",
                        password_hash="disabled-test-principal",
                        role="owner",
                        active=True,
                    ))
            target = AuthorizedTargets(engine).create_private(
                {"id": owner, "role": "owner"},
                label="Operator fixture",
                origin="http://127.0.0.1:8080",
                authorization_reference="Disposable operator test target",
            )
            environment = {
                "CHOSENBBH_DATABASE_URL": url,
                "CHOSENBBH_AUTHORIZED_TARGET_ID": target["id"],
                "CHOSENBBH_OPERATOR_OWNER_ID": owner,
            }
            try:
                with patch.dict("os.environ", environment, clear=False):
                    identifier = self.invoke("start").strip()
                    with engine.connect() as conn:
                        saved_owner = conn.execute(select(
                            owned_web_probe_jobs.c.owner_id).where(
                            owned_web_probe_jobs.c.id == identifier)).scalar_one()
                    self.assertEqual(saved_owner, owner)

                    status = json.loads(self.invoke("status"))
                    self.assertEqual([row["id"] for row in status], [identifier])

                    dashboard = json.loads(self.invoke("dashboard"))
                    self.assertEqual(dashboard["scope"], "owned_records_only")
                    self.assertEqual(
                        dashboard["owned_web_probe"]["jobs"]["queued"], 1)
                    self.assertEqual(
                        dashboard["owned_web_probe"]["latest"]["id"], identifier)
                    self.assertEqual(
                        dashboard["owned_web_probe"]["latest"]["tools"], [])

                    report = json.loads(self.invoke("report", identifier))
                    self.assertEqual(report["id"], identifier)
                    self.assertEqual(report["state"], "queued")
            finally:
                engine.dispose()

    def test_foreign_job_and_inactive_owner_are_unavailable(self):
        with TemporaryDirectory() as directory:
            url = "sqlite:///" + str(Path(directory) / "operator.db")
            engine = make_engine(url)
            initialize_database(engine)
            owner = "00000000-0000-0000-0000-000000000011"
            other = "00000000-0000-0000-0000-000000000012"
            with engine.begin() as conn:
                conn.execute(insert(users).values(id=owner,
                    email="owner@example.test", password_hash="disabled",
                    role="owner", active=True))
                conn.execute(insert(users).values(id=other,
                    email="other@example.test", password_hash="disabled",
                    role="owner", active=False))
                conn.execute(insert(owned_web_probe_jobs).values(
                    id="00000000-0000-0000-0000-000000000099",
                    owner_id=owner, origin="http://fixture.invalid:8080",
                    state="queued", attempts=0, created_at=1,
                    request_budget=40))
            try:
                environment = {
                    "CHOSENBBH_DATABASE_URL": url,
                    "CHOSENBBH_AUTHORIZED_TARGET_ID": "00000000-0000-0000-0000-000000000098",
                    "CHOSENBBH_OPERATOR_OWNER_ID": other,
                }
                with patch.dict("os.environ", environment, clear=False):
                    with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                        self.invoke("status")
            finally:
                engine.dispose()
