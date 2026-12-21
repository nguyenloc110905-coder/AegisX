"""Apply Alembic migrations only to an explicitly named test database."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
API_ROOT = ROOT / "apps" / "api"
ENVIRONMENT_VARIABLE = "AEGISX_TEST_POSTGRES_URL"


def dedicated_test_database_url() -> str:
    database_url = os.environ.get(ENVIRONMENT_VARIABLE)
    if not database_url:
        raise ValueError(f"{ENVIRONMENT_VARIABLE} is required")

    parsed = urlsplit(database_url)
    database_name = unquote(parsed.path).strip("/")
    if parsed.scheme != "postgresql+asyncpg" or not database_name.endswith("_test"):
        raise ValueError(
            "refusing non-test database: expected a postgresql+asyncpg URL "
            "whose database name ends with '_test'"
        )
    return database_url


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--validate-only", action="store_true")
    arguments = parser.parse_args()

    try:
        database_url = dedicated_test_database_url()
    except ValueError as error:
        print(error, file=sys.stderr)
        return 2

    if arguments.validate_only:
        print("dedicated test database verified")
        return 0

    environment = dict(os.environ)
    environment["DATABASE_URL"] = database_url
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "-c", "alembic.ini", "upgrade", "head"],
        cwd=API_ROOT,
        env=environment,
        check=False,
    )
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
