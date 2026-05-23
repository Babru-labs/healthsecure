"""enforce finding org_id matches scan org_id

Revision ID: debb64caef2a
Revises: 11d8d5d687a4
Create Date: 2026-05-23 22:23:14.056602

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'debb64caef2a'
down_revision: Union[str, Sequence[str], None] = '11d8d5d687a4'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.execute("""
        CREATE OR REPLACE FUNCTION check_finding_org_matches_scan()
        RETURNS TRIGGER AS $$
        DECLARE
            scan_org_id UUID;
        BEGIN
            SELECT organization_id INTO scan_org_id
            FROM scans WHERE id = NEW.scan_id;

            IF scan_org_id IS NULL THEN
                RAISE EXCEPTION 'scan % does not exist', NEW.scan_id;
            END IF;

            IF NEW.organization_id != scan_org_id THEN
                RAISE EXCEPTION 'finding.organization_id (%) does not match scans.organization_id (%) for scan %',
                    NEW.organization_id, scan_org_id, NEW.scan_id;
            END IF;

            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;

        CREATE TRIGGER trg_findings_org_matches_scan
        BEFORE INSERT OR UPDATE OF organization_id, scan_id ON findings
        FOR EACH ROW
        EXECUTE FUNCTION check_finding_org_matches_scan();
    """)


def downgrade() -> None:
    """Downgrade schema."""
    op.execute("DROP TRIGGER IF EXISTS trg_findings_org_matches_scan ON findings;")
    op.execute("DROP FUNCTION IF EXISTS check_finding_org_matches_scan();")
