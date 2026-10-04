"""Add promoted realtime process identity to Events."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0007_realtime_process_identity"
down_revision: str | None = "0006_event_retention_index"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("events", sa.Column("process_boot_id", sa.Uuid(), nullable=True))
    op.add_column("events", sa.Column("process_start_time_ns", sa.BigInteger(), nullable=True))
    op.add_column("events", sa.Column("kernel_event_time_ns", sa.BigInteger(), nullable=True))
    op.create_check_constraint(
        "ck_events_non_negative_process_start_time_ns",
        "events",
        "process_start_time_ns IS NULL OR process_start_time_ns >= 0",
    )
    op.create_check_constraint(
        "ck_events_non_negative_kernel_event_time_ns",
        "events",
        "kernel_event_time_ns IS NULL OR kernel_event_time_ns >= 0",
    )
    op.create_index(
        "ix_events_process_identity",
        "events",
        [
            "device_id",
            "process_boot_id",
            "process_id",
            "process_start_time_ns",
            "timestamp",
        ],
        unique=False,
    )
    op.create_index(
        "ix_events_source_event_type_ingested_at",
        "events",
        ["source", "event_type", "ingested_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_events_source_event_type_ingested_at", table_name="events")
    op.drop_index("ix_events_process_identity", table_name="events")
    op.drop_constraint(
        "ck_events_non_negative_kernel_event_time_ns",
        "events",
        type_="check",
    )
    op.drop_constraint(
        "ck_events_non_negative_process_start_time_ns",
        "events",
        type_="check",
    )
    op.drop_column("events", "kernel_event_time_ns")
    op.drop_column("events", "process_start_time_ns")
    op.drop_column("events", "process_boot_id")
