"""Poll and execute authorized repository research jobs."""

import argparse
import logging
import os

from .activity import ProcessActivity
from .database import make_engine
from .director import ResearchDirector
from .jobs import JobStopped, ResearchQueue
from .migrations import require_current
from .research import AnalyzerUnavailable
from .shutdown import shutdown_main


def execute_one(queue, director=None) -> bool:
    """Execute one leased job, preserving durable queue failure semantics."""
    job = queue.claim()
    if job is None:
        return False
    director = director or ResearchDirector()
    identifier, token = job["id"], job["lease_token"]

    def checkpoint():
        return queue.check(identifier, token)

    try:
        grant = checkpoint()
        result = director.run(
            grant,
            job["owner_id"],
            grant.program_id,
            cancellation_check=checkpoint,
            prior_result=queue.prior_result(job),
        )
        checkpoint()
        queue.finish(identifier, token, result)
    except JobStopped as error:
        queue.fail(identifier, token, str(error), retry=False)
    except AnalyzerUnavailable:
        queue.fail(identifier, token, "analyzer_unavailable", retry=False)
    except Exception:
        logging.exception("Authorized repository research job failed")
        queue.fail(identifier, token, "research_failed", retry=True)
    return True


@shutdown_main
def main(shutdown):
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    url = os.environ.get("CHOSENBBH_DATABASE_URL")
    if not url:
        parser.error("CHOSENBBH_DATABASE_URL is required")
    engine = make_engine(url)
    queue = ResearchQueue(engine)
    activity = ProcessActivity(engine, "research_worker")
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    try:
        while not shutdown.requested:
            require_current(engine)
            activity.pulse()
            worked = execute_one(queue)
            activity.pulse()
            if args.once:
                break
            if not worked:
                shutdown.wait(2)
    finally:
        activity.stop()
        engine.dispose()


if __name__ == "__main__":
    main()
