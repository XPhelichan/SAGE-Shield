"""attack_chains: add source / confidence (M-11)

Revision ID: 8f1c2d3a4b5c
Revises: 424bcce24db7
Create Date: 2026-12-18

区分「场景脚本注入的事实链」(ground_truth) 与「模型由图推算的链」(inferred)，
并记录推导置信度，避免用注入结果反证模型的自证问题。
"""

from alembic import op
import sqlalchemy as sa

revision = "8f1c2d3a4b5c"
down_revision = "424bcce24db7"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("attack_chains") as batch_op:
        batch_op.add_column(
            sa.Column("source", sa.String(), nullable=False,
                      server_default="ground_truth"))
        batch_op.add_column(sa.Column("confidence", sa.Float(), nullable=True))
    op.create_index("ix_attack_chains_source", "attack_chains", ["source"])


def downgrade() -> None:
    op.drop_index("ix_attack_chains_source", table_name="attack_chains")
    with op.batch_alter_table("attack_chains") as batch_op:
        batch_op.drop_column("confidence")
        batch_op.drop_column("source")
