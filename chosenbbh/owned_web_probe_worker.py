"""Poll and execute owner-queued scans of the configured private fixture."""

import argparse
import logging
import os

from .activity import ProcessActivity
from .database import make_engine
from .migrations import require_current
from .owned_web_probe_jobs import OwnedWebProbeJobs
from .shutdown import shutdown_main


@shutdown_main
def main(shutdown):
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    url = os.environ.get("CHOSENBBH_DATABASE_URL")
    if not url:
        parser.error("CHOSENBBH_DATABASE_URL is required")
    engine = make_engine(url)
    activity = ProcessActivity(engine, "owned_web_probe_worker")
    try:
        logging.basicConfig(level=logging.INFO, format="%(message)s")
        while not shutdown.requested:
            require_current(engine)
            activity.pulse()
            worked = OwnedWebProbeJobs(engine).run_once()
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
