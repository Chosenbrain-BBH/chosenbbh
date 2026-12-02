"""Independent durable research worker, currently local static analysis only."""
from .shutdown import shutdown_main
import argparse
import os
import subprocess
import json
import logging
from pathlib import Path
from sqlalchemy.exc import OperationalError

from .database import make_engine
from .accounts import AccessDenied
from .jobs import ResearchQueue, JobStopped
from .migrations import require_current
from .activity import ProcessActivity
from .policy import PolicyDenied
from .research import scan_repository, require_source_analyzer, AnalyzerUnavailable
from .director import ResearchDirector
from .memory import ResearchMemory
from .advisory_snapshots import AdvisorySnapshots

logger = logging.getLogger("chosenbbh.worker")


def run_once(engine, *, reasoner=None, reasoner_factory=None, requested_models=False,
             observation_only=False, shutdown=None):
    if reasoner is not None and reasoner_factory is not None:
        raise ValueError('Choose an injected reasoner or job-bound reasoner factory')
    model_assisted = reasoner is not None or reasoner_factory is not None
    if requested_models and reasoner_factory is None:
        raise ValueError('Requested model jobs require a job-bound reasoner factory')
    if type(observation_only) is not bool or observation_only and not requested_models:
        raise ValueError('Stored observation analysis requires its model configuration')
    AdvisorySnapshots(engine).expire()
    from .repository_advisories import RepositoryAdvisories
    RepositoryAdvisories(engine).expire()
    if not observation_only:
        require_source_analyzer()
    queue = ResearchQueue(engine)
    job = queue.claim(model_assisted=model_assisted, requested_models=requested_models,
        observation_only=observation_only)
    if job is None:
        return False
    identifier, token = job["id"], job["lease_token"]
    try:
        if reasoner_factory is not None:
            reasoner = reasoner_factory(job)
            if reasoner is None:
                raise ValueError('Model-assisted job requires its configured reasoner')
        def check_active():
            if shutdown is not None and shutdown.requested:
                raise JobStopped("worker_shutdown")
            return queue.check(identifier, token)
        grant = check_active()
        from .observation_analysis import ObservationAnalysis
        analysis = ObservationAnalysis(engine)
        if analysis.is_analysis(job):
            if not requested_models or reasoner is None:
                raise AccessDenied('Observation analysis requires its funded model worker')
            queue = analysis
            result = analysis.run(job, reasoner, check_active)
        elif grant.source_language == 'go':
            if model_assisted:
                from .go_reasoning import GoAdvisoryReasoner
                if not requested_models or not isinstance(reasoner, GoAdvisoryReasoner):
                    raise AccessDenied('Go model jobs require their funded requested profile')
            result = ResearchDirector().inspect_go(grant, job['owner_id'], grant.program_id,
                cancellation_check=check_active,memory_lookup=ResearchMemory(engine).related,
                reasoner=reasoner)
        else:
            result = ResearchDirector().run(grant, job["owner_id"], grant.program_id, scanner=scan_repository,
                cancellation_check=check_active, prior_result=queue.prior_result(job),
                reasoner=reasoner, memory_lookup=ResearchMemory(engine).related)
        check_active()
        queue.finish(identifier, token, result)
    except JobStopped as exc:
        queue.fail(identifier, token, str(exc), retry=str(exc) == "worker_shutdown" and not model_assisted)
    except (PolicyDenied, AccessDenied):
        queue.fail(identifier, token, "authorization_unavailable")
    except subprocess.TimeoutExpired:
        queue.fail(identifier, token, "model_assisted_failure" if model_assisted else "source_analyzer_timeout", retry=not model_assisted)
    except RuntimeError:
        queue.fail(identifier, token, "model_assisted_failure" if model_assisted else "scanner_failure", retry=not model_assisted)
    except Exception:
        # Never persist exception strings containing confidential paths or tool output.
        queue.fail(identifier, token, "model_assisted_failure" if model_assisted else "worker_failure", retry=not model_assisted)
    logger.info(json.dumps({"event": "job_attempt_finished", "job_id": identifier}))
    return True


@shutdown_main
def main(shutdown):
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true")
    parser.add_argument('--model-config', type=Path)
    parser.add_argument('--check-model-config', action='store_true')
    parser.add_argument('--observe-stored', action='store_true')
    args = parser.parse_args()
    if args.check_model_config and not args.model_config:
        parser.error('--check-model-config requires --model-config')
    if args.observe_stored and not args.model_config:
        parser.error('--observe-stored requires --model-config')
    url = os.environ.get("CHOSENBBH_DATABASE_URL")
    if not url:
        parser.error("CHOSENBBH_DATABASE_URL is required")
    if url.startswith("sqlite:") and os.environ.get("CHOSENBBH_ENV") != "development":
        parser.error("SQLite is allowed only in explicit development mode")
    engine = make_engine(url)
    activity = ProcessActivity(engine, 'observation_model_worker' if args.observe_stored else 'research_worker')
    try:
        require_current(engine)
        factory = None
        if args.model_config:
            from .model_configuration import load_model_factory
            try:
                factory = load_model_factory(engine, args.model_config)
            except (ValueError, RuntimeError, AccessDenied):
                parser.error('Private model configuration or approval unavailable')
            if args.check_model_config:
                print(json.dumps({'event': 'model_configuration_validated',
                    'configured_bindings': len(factory.bindings), 'dispatch_performed': False}))
                return
        logging.basicConfig(level=logging.INFO, format="%(message)s")
        while not shutdown.requested:
            try:
                activity.pulse()
                if args.observe_stored:
                    from .observation_analysis import ObservationAnalysis
                    preparation = ObservationAnalysis(engine).prepare_available(factory.bindings)
                    if preparation['held_sources']:
                        logger.warning(json.dumps(dict(event='observation_preparation_held', **preparation)))
                worked = run_once(engine, reasoner_factory=factory, requested_models=factory is not None,
                    observation_only=args.observe_stored, shutdown=shutdown)
                activity.pulse()
            except AnalyzerUnavailable:
                logger.warning(json.dumps({'event': 'source_analyzer_unavailable', 'retry_seconds': 5}))
                if args.once:
                    raise SystemExit(1)
                shutdown.wait(5)
                continue
            except OperationalError:
                logger.warning(json.dumps({"event": "database_unavailable", "retry_seconds": 5}))
                if args.once:
                    raise
                shutdown.wait(5)
                continue
            if args.once:
                break
            if not worked:
                shutdown.wait(2)
    finally:
        activity.stop()
        engine.dispose()


if __name__ == "__main__":
    main()
