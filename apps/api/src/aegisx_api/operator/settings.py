from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class LocalAgentSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    state_directory: Path = Field(
        default=Path.home() / ".local" / "state" / "aegisx",
        validation_alias="AEGISX_AGENT_STATE_DIR",
    )
