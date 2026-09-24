import pytest
from conftest import assert_dedicated_test_database


@pytest.mark.parametrize(
    "database_url",
    [
        "postgresql+asyncpg://aegisx:aegisx@localhost:5432/aegisx",
        "postgresql+asyncpg:///aegisx",
        "postgresql://localhost/aegisx?sslmode=disable",
    ],
)
def test_guard_rejects_development_database(database_url: str) -> None:
    with pytest.raises(pytest.UsageError, match="dedicated test database"):
        assert_dedicated_test_database(database_url)


@pytest.mark.parametrize(
    "database_url",
    [
        "postgresql+asyncpg://aegisx:aegisx@localhost:5432/aegisx_test",
        "postgresql+asyncpg:///test_aegisx",
        "sqlite+aiosqlite:///:memory:",
    ],
)
def test_guard_allows_non_development_database(database_url: str) -> None:
    assert_dedicated_test_database(database_url)
