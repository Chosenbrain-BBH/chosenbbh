from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from sqlalchemy import select

from chosenbbh.accounts import Accounts
from chosenbbh.database import (
    initialize_database, make_engine, records, research_jobs,
)
from chosenbbh.jobs import ResearchQueue
from chosenbbh.research import RepositoryGrant
from chosenbbh.worker import run_once


class ResearchWorkerTests(unittest.TestCase):
    def test_real_worker_completes_authorized_source_job(self):
        with TemporaryDirectory() as directory:
            engine = make_engine("sqlite:///" + str(Path(directory) / "app.db"))
            initialize_database(engine)
            accounts = Accounts(engine)
            owner_id = accounts.bootstrap_owner(
                "owner@example.test", "controlled-password-123")
            actor = {"id": owner_id, "role": "owner"}
            root = Path(directory) / "fixture"
            root.mkdir()
            (root / "source.py").write_text(
                "import subprocess\nsubprocess.run('fixture', shell=True)\n")
            grant = RepositoryGrant(
                owner_id, "owned-source", root, "owned-test",
                datetime.now(timezone.utc) + timedelta(minutes=10), True)
            queue = ResearchQueue(engine)
            authorization = queue.approve_repository(owner_id, grant)
            job_id = queue.enqueue(actor, authorization, "worker-test")

            self.assertTrue(run_once(engine))
            self.assertFalse(run_once(engine))
            with engine.connect() as connection:
                job = connection.execute(select(research_jobs).where(
                    research_jobs.c.id == job_id)).mappings().one()
                record = connection.execute(select(records).where(
                    records.c.id == job_id)).mappings().one()
            self.assertEqual(job["state"], "succeeded")
            self.assertEqual(record["kind"], "investigation")
            engine.dispose()


if __name__ == "__main__":
    unittest.main()
