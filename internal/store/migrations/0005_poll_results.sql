CREATE TABLE poll_results (
    repository text NOT NULL,
    hour timestamptz NOT NULL,
    outcome text NOT NULL,
    polls integer NOT NULL DEFAULT 1 CHECK (polls > 0),
    last_at timestamptz NOT NULL,
    PRIMARY KEY (repository, hour, outcome)
);

ALTER TABLE pull_requests ADD COLUMN closed_at timestamptz;

UPDATE pull_requests SET closed_at = last_seen_at WHERE NOT open;
