"""Poll saved private-fixture scans and reproduce their observations."""

import argparse
import os

from .activity import ProcessActivity
from .database import make_engine
from .migrations import require_current
from .owned_web_recheck_jobs import OwnedWebRecheckJobs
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
    activity = ProcessActivity(engine, "owned_web_recheck_worker")
    try:
        while not shutdown.requested:
            require_current(engine)
            activity.pulse()
            worked = OwnedWebRecheckJobs(engine).run_once()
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
