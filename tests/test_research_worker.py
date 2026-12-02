import unittest

from chosenbbh.jobs import JobStopped
from chosenbbh.worker import execute_one


class Grant:
    program_id = "owned-source"


class Queue:
    def __init__(self, job=None, error=None):
        self.job = job
        self.error = error
        self.finished = None
        self.failed = None
        self.checks = 0

    def claim(self):
        return self.job

    def check(self, identifier, token):
        self.checks += 1
        if self.error is not None:
            raise self.error
        return Grant()

    def prior_result(self, job):
        return {"scan_outcome": "unchanged"}

    def finish(self, identifier, token, result):
        self.finished = (identifier, token, result)

    def fail(self, identifier, token, code, *, retry):
        self.failed = (identifier, token, code, retry)


class Director:
    def run(self, grant, owner_id, program_id, **kwargs):
        kwargs["cancellation_check"]()
        return {"owner_id": owner_id, "program_id": program_id,
                "policy_reference": "owned-test"}


class ResearchWorkerTests(unittest.TestCase):
    def test_idle_queue_does_no_work(self):
        self.assertFalse(execute_one(Queue()))

    def test_successful_job_is_checkpointed_and_finished(self):
        queue = Queue({"id": "job", "lease_token": "token",
                       "owner_id": "owner"})
        self.assertTrue(execute_one(queue, Director()))
        self.assertGreaterEqual(queue.checks, 3)
        self.assertEqual(queue.finished[0:2], ("job", "token"))
        self.assertIsNone(queue.failed)

    def test_revoked_job_is_not_retried(self):
        queue = Queue({"id": "job", "lease_token": "token",
                       "owner_id": "owner"}, JobStopped("authorization_unavailable"))
        self.assertTrue(execute_one(queue, Director()))
        self.assertEqual(queue.failed,
                         ("job", "token", "authorization_unavailable", False))

    def test_unexpected_failure_uses_bounded_retry(self):
        class BrokenDirector:
            def run(self, *args, **kwargs):
                raise RuntimeError("internal detail")

        queue = Queue({"id": "job", "lease_token": "token",
                       "owner_id": "owner"})
        self.assertTrue(execute_one(queue, BrokenDirector()))
        self.assertEqual(queue.failed,
                         ("job", "token", "research_failed", True))


if __name__ == "__main__":
    unittest.main()
