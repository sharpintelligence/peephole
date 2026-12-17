ALTER TABLE soak_ledger ADD COLUMN last_seen_at timestamptz;
UPDATE soak_ledger SET last_seen_at = first_seen_at;
ALTER TABLE soak_ledger ALTER COLUMN last_seen_at SET NOT NULL;
ALTER TABLE soak_ledger ADD CHECK (last_seen_at >= first_seen_at);
ALTER TABLE soak_ledger ADD COLUMN pushed_at timestamptz;
