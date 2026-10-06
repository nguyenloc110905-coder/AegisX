import asyncio
from datetime import timedelta
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from aegisx_api.config import Settings
from aegisx_api.console.app import AegisXConsole
from aegisx_api.console.repository import ConsoleRepository


class LocalAgentSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    state_directory: Path = Field(
        default=Path.home() / ".local" / "state" / "aegisx",
        validation_alias="AEGISX_AGENT_STATE_DIR",
    )


def _runtime_path() -> Path:
    return LocalAgentSettings().state_directory.expanduser() / "agent-runtime.json"


async def _run() -> None:
    settings = Settings()
    repository = ConsoleRepository.from_url(
        settings.database_url,
        stale_after=timedelta(seconds=settings.device_stale_after_seconds),
    )
    try:
        await AegisXConsole(repository, runtime_path=_runtime_path()).run_async()
    finally:
        await repository.close()


def main() -> None:
    asyncio.run(_run())


if __name__ == "__main__":
    main()
