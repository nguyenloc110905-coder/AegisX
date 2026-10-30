from pathlib import Path

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from aegisx_agent.realtime.coordinator import RealtimeMode


class AgentSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    api_url: str = Field(
        default="http://127.0.0.1:8000",
        validation_alias=AliasChoices("AEGISX_API_URL", "API_URL"),
    )
    state_directory: Path = Field(
        default=Path.home() / ".local" / "state" / "aegisx",
        validation_alias="AEGISX_AGENT_STATE_DIR",
    )
    max_processes: int = Field(default=40, ge=1, le=49)
    max_network_connections: int = Field(default=200, ge=1, le=1000)
    batch_size: int = Field(default=100, ge=1, le=100)
    max_outbox_events: int = Field(default=10_000, ge=100, le=1_000_000)
    local_telemetry_max_bytes: int = Field(
        default=256 * 1024 * 1024,
        ge=64 * 1024 * 1024,
        le=10 * 1024 * 1024 * 1024,
        validation_alias="AEGISX_LOCAL_TELEMETRY_MAX_BYTES",
    )
    request_timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    collection_interval_seconds: float = Field(default=30.0, ge=5, le=3600)
    max_backoff_seconds: float = Field(default=300.0, ge=5, le=3600)
    emit_process_resource_usage: bool = Field(
        default=False,
        validation_alias="AEGISX_EMIT_PROCESS_RESOURCE_USAGE",
    )
    emit_network_snapshot_observations: bool = Field(
        default=False,
        validation_alias="AEGISX_EMIT_NETWORK_SNAPSHOT_OBSERVATIONS",
    )
    realtime_mode: RealtimeMode = Field(
        default=RealtimeMode.OFF,
        validation_alias="AEGISX_REALTIME_MODE",
    )
    credential_telemetry: bool = Field(
        default=False, validation_alias="AEGISX_CREDENTIAL_TELEMETRY"
    )
    exec_provenance: bool = Field(default=False, validation_alias="AEGISX_EXEC_PROVENANCE")
    ebpf_helper_path: Path = Field(
        default=Path("/usr/libexec/aegisx/aegisx-ebpf-helper"),
        validation_alias="AEGISX_EBPF_HELPER_PATH",
    )
    ebpf_ring_bytes: int = Field(
        default=8 * 1024 * 1024,
        ge=1024 * 1024,
        le=64 * 1024 * 1024,
        validation_alias="AEGISX_EBPF_RING_BYTES",
    )
    ebpf_heartbeat_seconds: float = Field(
        default=5,
        ge=1,
        le=30,
        validation_alias="AEGISX_EBPF_HEARTBEAT_SECONDS",
    )
    ebpf_start_timeout_seconds: float = Field(
        default=10,
        ge=2,
        le=60,
        validation_alias="AEGISX_EBPF_START_TIMEOUT_SECONDS",
    )
    realtime_restart_max_seconds: float = Field(
        default=300,
        ge=30,
        le=3600,
        validation_alias="AEGISX_REALTIME_RESTART_MAX_SECONDS",
    )

    @field_validator("ebpf_helper_path")
    @classmethod
    def validate_helper_path(cls, value: Path) -> Path:
        if not value.is_absolute():
            raise ValueError("eBPF helper path must be absolute")
        if value.is_symlink():
            raise ValueError("eBPF helper path must not be a symlink")
        return value

    @field_validator("ebpf_ring_bytes")
    @classmethod
    def validate_ring_bytes(cls, value: int) -> int:
        if value & (value - 1):
            raise ValueError("eBPF ring bytes must be a power of two")
        return value
