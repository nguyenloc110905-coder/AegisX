import os
from urllib.parse import unquote, urlsplit

import pytest


def assert_dedicated_test_database(database_url: str) -> None:
    parsed = urlsplit(database_url)
    database_name = unquote(parsed.path).strip("/")
    if parsed.scheme.startswith("postgresql") and database_name == "aegisx":
        raise pytest.UsageError(
            "AEGISX_TEST_POSTGRES_URL must use a dedicated test database; "
            "refusing development database 'aegisx'"
        )


def pytest_sessionstart(session: pytest.Session) -> None:
    del session
    database_url = os.getenv("AEGISX_TEST_POSTGRES_URL")
    if database_url:
        assert_dedicated_test_database(database_url)
