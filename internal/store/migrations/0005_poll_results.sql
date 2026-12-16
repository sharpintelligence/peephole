CREATE TABLE poll_results (
    repository text NOT NULL,
    hour timestamptz NOT NULL,
    successes integer NOT NULL DEFAULT 0 CHECK (successes >= 0),
    failures integer NOT NULL DEFAULT 0 CHECK (failures >= 0),
    last_success_at timestamptz,
    last_failure_at timestamptz,
    last_failure text,
    PRIMARY KEY (repository, hour)
);
