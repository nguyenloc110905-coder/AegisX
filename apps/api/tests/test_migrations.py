from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory

from aegisx_api.models.event import Event


def test_migration_head_is_single_and_named() -> None:
    api_root = Path(__file__).parents[1]
    config = Config(api_root / "alembic.ini")
    config.set_main_option("script_location", str(api_root / "alembic"))

    scripts = ScriptDirectory.from_config(config)

    assert scripts.get_heads() == ["0007_realtime_process_identity"]


def test_event_model_declares_realtime_identity_and_retention_indexes() -> None:
    indexes = {
        index.name: tuple(column.name for column in index.columns)
        for index in Event.__table__.indexes
    }

    assert indexes["ix_events_process_identity"] == (
        "device_id",
        "process_boot_id",
        "process_id",
        "process_start_time_ns",
        "timestamp",
    )
    assert indexes["ix_events_source_event_type_ingested_at"] == (
        "source",
        "event_type",
        "ingested_at",
    )
