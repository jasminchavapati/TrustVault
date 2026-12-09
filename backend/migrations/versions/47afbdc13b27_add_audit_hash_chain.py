"""Add audit hash chain

Revision ID: 47afbdc13b27
Revises: 2ad79c8b18a2
Create Date: 2026-12-09 22:05:59.629485

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '47afbdc13b27'
down_revision = '2ad79c8b18a2'
branch_labels = None
depends_on = None


import hmac
import json
import os
from datetime import timezone

import sqlalchemy as sa
from alembic import op


def audit_key():
    try:
        key = bytes.fromhex(os.environ["AUDIT_HMAC_KEY"])
    except (KeyError, ValueError):
        raise RuntimeError("Set AUDIT_HMAC_KEY to a 64-character hex key.") from None
    if len(key) != 32:
        raise RuntimeError("Set AUDIT_HMAC_KEY to a 64-character hex key.")
    return key


def audit_digest(key, position, previous_hash, actor_id, action, document_id, created_at):
    timestamp = created_at.astimezone(timezone.utc).isoformat(timespec="microseconds")
    payload = json.dumps(
        [1, position, previous_hash, actor_id, action, document_id, timestamp],
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hmac.new(key, payload, "sha256").hexdigest()


def upgrade():
    key = audit_key()
    op.add_column("audit_logs", sa.Column("chain_position", sa.BigInteger()))
    op.add_column("audit_logs", sa.Column("previous_hash", sa.String(64)))
    op.add_column("audit_logs", sa.Column("entry_hash", sa.String(64)))
    op.create_table(
        "audit_chain_state",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("last_position", sa.BigInteger(), nullable=False),
        sa.Column("last_hash", sa.String(64), nullable=False),
        sa.CheckConstraint("id = 1", name="ck_audit_chain_state_singleton"),
    )

    conn = op.get_bind()
    rows = conn.execute(sa.text(
        "SELECT id, actor_id, action, document_id, created_at FROM audit_logs ORDER BY id"
    )).mappings().all()
    position, previous_hash = 0, "0" * 64
    for row in rows:
        position += 1
        digest = audit_digest(
            key, position, previous_hash, row["actor_id"], row["action"],
            row["document_id"], row["created_at"],
        )
        conn.execute(
            sa.text(
                "UPDATE audit_logs SET chain_position = :position, "
                "previous_hash = :previous, entry_hash = :digest WHERE id = :id"
            ),
            {"position": position, "previous": previous_hash, "digest": digest, "id": row["id"]},
        )
        previous_hash = digest

    for name in ("chain_position", "previous_hash", "entry_hash"):
        op.alter_column("audit_logs", name, nullable=False)
    op.create_unique_constraint("uq_audit_logs_chain_position", "audit_logs", ["chain_position"])
    conn.execute(
        sa.text(
            "INSERT INTO audit_chain_state (id, last_position, last_hash) "
            "VALUES (1, :position, :digest)"
        ),
        {"position": position, "digest": previous_hash},
    )


def downgrade():
    op.drop_table("audit_chain_state")
    op.drop_constraint("uq_audit_logs_chain_position", "audit_logs", type_="unique")
    for name in ("entry_hash", "previous_hash", "chain_position"):
        op.drop_column("audit_logs", name)
