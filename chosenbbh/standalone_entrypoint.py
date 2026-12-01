"""Build the private database connection and start a standalone service."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import sys
from urllib.parse import quote


class StandaloneConfigurationError(RuntimeError):
    pass


def _text(environment, name: str, *, maximum: int = 255) -> str:
    value = environment.get(name)
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise StandaloneConfigurationError(f"{name} is required")
    if any(character in value for character in "\r\n\x00"):
        raise StandaloneConfigurationError(f"{name} is invalid")
    return value


def read_secret(path_text: str, *, maximum: int = 1024) -> str:
    path = Path(path_text)
    if not path.is_absolute() or path.is_symlink():
        raise StandaloneConfigurationError("Database password file must be absolute and non-symlinked")
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as error:
        raise StandaloneConfigurationError("Database password file is unavailable") from error
    try:
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode) or details.st_size < 1 or details.st_size > maximum:
            raise StandaloneConfigurationError("Database password file is invalid")
        raw = os.read(descriptor, maximum + 1)
    finally:
        os.close(descriptor)
    try:
        value = raw.decode("utf-8").rstrip("\r\n")
    except UnicodeDecodeError as error:
        raise StandaloneConfigurationError("Database password file is invalid") from error
    if not value or len(value.encode("utf-8")) > maximum or "\x00" in value or "\n" in value or "\r" in value:
        raise StandaloneConfigurationError("Database password file is invalid")
    return value


def database_url(environment=None) -> str:
    values = os.environ if environment is None else environment
    host = _text(values, "CHOSENBBH_DATABASE_HOST")
    port = _text(values, "CHOSENBBH_DATABASE_PORT", maximum=5)
    user = _text(values, "CHOSENBBH_DATABASE_USER")
    database = _text(values, "CHOSENBBH_DATABASE_NAME")
    password_file = _text(values, "CHOSENBBH_DATABASE_PASSWORD_FILE", maximum=4096)
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise StandaloneConfigurationError("CHOSENBBH_DATABASE_PORT is invalid")
    password = read_secret(password_file)
    return "postgresql+psycopg://{}:{}@{}:{}/{}".format(
        quote(user, safe=""), quote(password, safe=""),
        quote(host, safe=""), port, quote(database, safe=""))


def main(argv=None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if not arguments:
        raise SystemExit("Standalone service command is required")
    environment = dict(os.environ)
    environment["CHOSENBBH_DATABASE_URL"] = database_url(environment)
    os.execvpe(arguments[0], arguments, environment)
    return 127


if __name__ == "__main__":
    raise SystemExit(main())
