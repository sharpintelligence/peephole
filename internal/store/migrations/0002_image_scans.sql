CREATE TABLE image_scans (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    image text NOT NULL,
    old_digest text NOT NULL,
    new_digest text NOT NULL,
    platforms text[] NOT NULL,
    last_wanted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    due_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    attempts integer NOT NULL DEFAULT 0,
    claim_hash bytea,
    claimed_until timestamptz,
    failure text,
    report jsonb,
    scanned_at timestamptz,
    UNIQUE (image, old_digest, new_digest, platforms),
    CHECK ((claim_hash IS NULL) = (claimed_until IS NULL)),
    CHECK ((report IS NULL) = (scanned_at IS NULL))
);

CREATE INDEX image_scans_by_due_time ON image_scans (due_at);
