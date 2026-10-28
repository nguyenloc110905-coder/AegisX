"""Align historical realtime check names without replacing checks or evidence."""

from collections.abc import Sequence

from alembic import op

revision: str = "0008_realtime_check_names"
down_revision: str | None = "0007_realtime_process_identity"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CHECKS = (
    (
        "ck_events_ck_events_non_negative_process_start_time_ns",
        "ck_events_non_negative_process_start_time_ns",
        "process_start_time_ns",
    ),
    (
        "ck_events_ck_events_non_negative_kernel_event_time_ns",
        "ck_events_non_negative_kernel_event_time_ns",
        "kernel_event_time_ns",
    ),
)


def _rename_checks(pairs: tuple[tuple[str, str, str], ...]) -> None:
    # Metadata-only ALTER still takes a table lock: never wait indefinitely.
    op.execute("SET LOCAL lock_timeout = '5s'")
    op.execute("SET LOCAL statement_timeout = '30s'")
    for source, target, column in pairs:
        # Accept only the validated historical predicate. Nonstandard schema
        # needs operator review, not an automatic repair of unknown constraints.
        definition = f"CHECK ((({column} IS NULL) OR ({column} >= 0)))"
        # Constants from this versioned migration, never endpoint/user input.
        op.execute(f"""DO $alignment$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
                       WHERE conrelid = 'events'::regclass
                         AND conname IN ('{source}', '{target}')
                         AND (contype <> 'c' OR NOT convalidated
                              OR pg_get_constraintdef(oid) <> '{definition}')) THEN
                RAISE EXCEPTION 'incompatible realtime check; migration aborted';
            END IF;
            IF EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
                       WHERE conrelid = 'events'::regclass AND conname = '{source}') THEN
                IF EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
                           WHERE conrelid = 'events'::regclass AND conname = '{target}') THEN
                    RAISE EXCEPTION 'ambiguous realtime check names; migration aborted';
                END IF;
                ALTER TABLE events RENAME CONSTRAINT "{source}" TO "{target}";
            ELSIF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
                              WHERE conrelid = 'events'::regclass AND conname = '{target}') THEN
                RAISE EXCEPTION 'required realtime check is missing; migration aborted';
            END IF;
        END;
        $alignment$;""")  # noqa: S608 -- fixed migration identifiers


def upgrade() -> None:
    _rename_checks(_CHECKS)


def downgrade() -> None:
    _rename_checks(tuple((target, source, column) for source, target, column in _CHECKS))
