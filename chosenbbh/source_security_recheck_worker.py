"""Poll and independently rerun saved source-security signals."""

import argparse
import os

from .activity import ProcessActivity
from .database import make_engine
from .migrations import require_current
from .shutdown import shutdown_main
from .source_security_recheck_jobs import SourceSecurityRecheckJobs


@shutdown_main
def main(shutdown):
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    url = os.environ.get("CHOSENBBH_DATABASE_URL")
    if not url:
        parser.error("CHOSENBBH_DATABASE_URL is required")
    engine = make_engine(url)
    activity = ProcessActivity(engine, "source_security_recheck_worker")
    try:
        while not shutdown.requested:
            require_current(engine)
            activity.pulse()
            worked = SourceSecurityRecheckJobs(engine).run_once()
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
