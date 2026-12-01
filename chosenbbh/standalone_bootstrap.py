"""Create the database schema and first standalone owner exactly once."""

from __future__ import annotations

import json
import os
from pathlib import Path

from sqlalchemy import func, select

from .accounts import Accounts, normalize_email
from .database import initialize_database, make_engine, users
from .standalone_entrypoint import read_secret, StandaloneConfigurationError


def bootstrap(database_url: str, owner_email: str, password_file: Path,
              *, allow_sqlite_test: bool = False) -> dict:
    if (not isinstance(database_url, str)
            or not (database_url.startswith("postgresql+")
                    or allow_sqlite_test and database_url.startswith("sqlite:"))):
        raise StandaloneConfigurationError("Fresh standalone PostgreSQL database required")
    email = normalize_email(owner_email)
    password = read_secret(str(password_file), maximum=512)
    engine = make_engine(database_url)
    try:
        initialize_database(engine)
        with engine.connect() as connection:
            account_count = connection.execute(select(func.count()).select_from(users)).scalar_one()
            owners = connection.execute(select(users.c.email).where(
                users.c.role == "owner", users.c.active.is_(True))).scalars().all()
        if account_count == 0:
            Accounts(engine).bootstrap_owner(email, password)
            state = "owner_created"
        elif account_count == 1 and owners == [email]:
            state = "already_configured"
        else:
            raise StandaloneConfigurationError(
                "Existing accounts do not match this standalone installation")
        return {"state": state, "owner_email": email, "schema": "current"}
    finally:
        engine.dispose()


def main() -> int:
    if os.environ.get("CHOSENBBH_ENV") != "development":
        raise SystemExit("One-time bootstrap requires the isolated setup profile")
    database_url = os.environ.get("CHOSENBBH_DATABASE_URL", "")
    owner_email = os.environ.get("CHOSENBBH_OWNER_EMAIL", "")
    password_path = Path(os.environ.get("CHOSENBBH_OWNER_PASSWORD_FILE", ""))
    try:
        result = bootstrap(database_url, owner_email, password_path)
    except (ValueError, OSError, StandaloneConfigurationError):
        raise SystemExit("Standalone bootstrap failed; verify the fresh database and setup inputs") from None
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
