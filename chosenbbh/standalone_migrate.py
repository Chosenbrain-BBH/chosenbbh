"""Apply additive database upgrades for an existing standalone installation."""

from __future__ import annotations

import json
import os

from sqlalchemy.exc import SQLAlchemyError

from .database import initialize_database, make_engine
from .migrations import require_current


def migrate(database_url: str, *, allow_sqlite_test: bool = False) -> dict:
    if (not isinstance(database_url, str)
            or not (database_url.startswith("postgresql+psycopg://")
                    or allow_sqlite_test and database_url.startswith("sqlite:"))):
        raise ValueError("Standalone migration requires PostgreSQL")
    engine = make_engine(database_url)
    try:
        initialize_database(engine)
        require_current(engine)
        return {"schema": "current"}
    finally:
        engine.dispose()


def main() -> int:
    if os.environ.get("CHOSENBBH_ENV") != "production":
        raise SystemExit("Standalone migration requires the production container")
    try:
        result = migrate(os.environ.get("CHOSENBBH_DATABASE_URL", ""))
    except (ValueError, OSError, RuntimeError, SQLAlchemyError):
        raise SystemExit(
            "Standalone migration failed; existing data was not replaced") from None
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
