"""Add non-executing append-only decision audit and restrictive evidence links."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0009_decision_foundation"
down_revision: str | None = "0008_realtime_check_names"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "decision_evaluations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("device_id", sa.Uuid(), nullable=False),
        sa.Column("incident_version", sa.Integer(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("requested_policy_id", sa.String(128), nullable=False),
        sa.Column("requested_policy_version", sa.Integer(), nullable=False),
        sa.Column("policy_id", sa.String(128), nullable=True),
        sa.Column("policy_version", sa.Integer(), nullable=True),
        sa.Column("policy_snapshot", sa.JSON(none_as_null=True), nullable=True),
        sa.Column("policy_digest", sa.String(64), nullable=True),
        sa.Column("unresolved_reason", sa.String(32), nullable=True),
        sa.Column("registry_digest", sa.String(64), nullable=False),
        sa.Column("evaluator_version", sa.Integer(), nullable=False),
        sa.Column("input_format_version", sa.Integer(), nullable=False),
        sa.Column("input_digest", sa.String(64), nullable=False),
        sa.Column("evaluation_key", sa.String(64), nullable=False),
        sa.Column("outcome", sa.String(32), nullable=False),
        sa.Column("recommended_action", sa.String(32), nullable=False),
        sa.Column("reason_codes", sa.JSON(), nullable=False),
        sa.Column("reasons", sa.JSON(), nullable=False),
        sa.Column("supporting_facts", sa.JSON(), nullable=False),
        sa.Column("benign_alternatives", sa.JSON(), nullable=False),
        sa.Column("missing_evidence", sa.JSON(), nullable=False),
        sa.Column("execution_supported", sa.Boolean(), nullable=False),
        sa.Column("assessment_snapshot", sa.JSON(), nullable=False),
        sa.Column("actor_context", sa.String(256), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["incident_id"],
            ["incidents.id"],
            name="fk_decision_evaluations_incident",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["device_id"],
            ["devices.id"],
            name="fk_decision_evaluations_device",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("evaluation_key", name="uq_decision_evaluations_evaluation_key"),
        sa.CheckConstraint("incident_version > 0", name="valid_incident_version"),
        sa.CheckConstraint("requested_policy_version > 0", name="valid_requested_policy_version"),
        sa.CheckConstraint(
            "length(requested_policy_id) BETWEEN 1 AND 128", name="valid_requested_policy_id"
        ),
        sa.CheckConstraint(
            "evaluator_version > 0 AND input_format_version > 0", name="valid_format_versions"
        ),
        sa.CheckConstraint(
            "length(input_digest) = 64 AND length(evaluation_key) = 64 "
            "AND length(registry_digest) = 64",
            name="valid_digests",
        ),
        sa.CheckConstraint("length(actor_context) BETWEEN 1 AND 256", name="valid_actor_context"),
        sa.CheckConstraint(
            "outcome IN ('NO_SECURITY_ACTION', 'HUMAN_REVIEW', 'BLOCKED')", name="valid_outcome"
        ),
        sa.CheckConstraint(
            "(outcome = 'HUMAN_REVIEW' AND recommended_action = 'MANUAL_REVIEW') OR "
            "(outcome IN ('NO_SECURITY_ACTION', 'BLOCKED') AND recommended_action = 'NONE')",
            name="valid_recommended_action",
        ),
        sa.CheckConstraint("execution_supported = false", name="execution_unsupported"),
        sa.CheckConstraint(
            "(policy_id IS NULL AND policy_version IS NULL AND policy_snapshot IS NULL "
            "AND policy_digest IS NULL AND unresolved_reason IS NOT NULL "
            "AND unresolved_reason = 'UNKNOWN_POLICY' AND outcome = 'BLOCKED') OR "
            "(policy_id IS NOT NULL AND policy_version IS NOT NULL AND policy_snapshot IS NOT NULL "
            "AND policy_digest IS NOT NULL AND unresolved_reason IS NULL "
            "AND policy_id = requested_policy_id AND policy_version = requested_policy_version "
            "AND policy_version > 0 AND length(policy_digest) = 64)",
            name="valid_policy_resolution",
        ),
    )
    op.create_index(
        "ix_decision_evaluations_incident_created",
        "decision_evaluations",
        ["incident_id", "created_at", "id"],
    )
    op.create_index("ix_decision_evaluations_device", "decision_evaluations", ["device_id"])
    for name, field, target in (
        ("decision_events", "event_id", "events"),
        ("decision_detections", "detection_id", "detections"),
        ("decision_candidates", "candidate_id", "correlation_candidates"),
    ):
        op.create_table(
            name,
            sa.Column("evaluation_id", sa.Uuid(), nullable=False),
            sa.Column(field, sa.Uuid(), nullable=False),
            sa.Column("fact_digest", sa.String(64), nullable=False),
            sa.PrimaryKeyConstraint("evaluation_id", field),
            sa.ForeignKeyConstraint(
                ["evaluation_id"],
                ["decision_evaluations.id"],
                name=f"fk_{name}_evaluation",
                ondelete="RESTRICT",
            ),
            sa.ForeignKeyConstraint(
                [field], [f"{target}.id"], name=f"fk_{name}_evidence", ondelete="RESTRICT"
            ),
            sa.CheckConstraint("length(fact_digest) = 64", name="valid_fact_digest"),
        )
        op.create_index(f"ix_{name}_{field}", name, [field])


def downgrade() -> None:
    for name in (
        "decision_candidates",
        "decision_detections",
        "decision_events",
        "decision_evaluations",
    ):
        op.drop_table(name)
