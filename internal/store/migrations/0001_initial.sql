CREATE TABLE leases (
    name text PRIMARY KEY,
    owner text NOT NULL,
    expires_at timestamptz NOT NULL
);

CREATE TABLE pull_requests (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    repository text NOT NULL,
    number integer NOT NULL CHECK (number > 0),
    title text NOT NULL,
    url text NOT NULL,
    author_id bigint NOT NULL,
    author_login text NOT NULL,
    open boolean NOT NULL DEFAULT true,
    comment_id bigint,
    comment_digest text,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (repository, number)
);

CREATE TABLE heads (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    pull_request_id bigint NOT NULL REFERENCES pull_requests (id),
    head_sha text NOT NULL,
    base_branch text NOT NULL,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    snapshot jsonb NOT NULL,
    collected_at timestamptz NOT NULL,
    UNIQUE (pull_request_id, head_sha, base_branch)
);

CREATE TABLE soak_ledger (
    datasource text NOT NULL,
    registry text NOT NULL,
    package text NOT NULL,
    version text NOT NULL,
    content text NOT NULL,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (datasource, registry, package, version, content)
);

CREATE TABLE decisions (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    repository text NOT NULL,
    number integer NOT NULL,
    head_sha text NOT NULL,
    base_branch text NOT NULL,
    outcome text NOT NULL CHECK (outcome IN ('merge', 'hold', 'needs-person')),
    code_outcome text NOT NULL CHECK (code_outcome IN ('merge', 'hold', 'needs-person')),
    reasons jsonb NOT NULL,
    facts jsonb NOT NULL,
    verdict jsonb,
    model text,
    policy_version text NOT NULL,
    peephole_version text NOT NULL,
    expires_at timestamptz,
    fingerprint text NOT NULL
);

CREATE INDEX decisions_by_pull_request ON decisions (repository, number, id DESC);
CREATE INDEX decisions_by_time ON decisions (recorded_at);

CREATE FUNCTION refuse_decision_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'the decision log is append-only: % refused', TG_OP
        USING ERRCODE = 'restrict_violation';
END;
$$;

CREATE TRIGGER decisions_refuse_row_change
    BEFORE UPDATE OR DELETE ON decisions
    FOR EACH ROW EXECUTE FUNCTION refuse_decision_change();

CREATE TRIGGER decisions_refuse_truncate
    BEFORE TRUNCATE ON decisions
    FOR EACH STATEMENT EXECUTE FUNCTION refuse_decision_change();

ALTER TABLE decisions ENABLE ALWAYS TRIGGER decisions_refuse_row_change;
ALTER TABLE decisions ENABLE ALWAYS TRIGGER decisions_refuse_truncate;
