CREATE TABLE api_tokens (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind text NOT NULL CHECK (kind = 'runner'),
    name text NOT NULL,
    digest bytea NOT NULL UNIQUE CHECK (octet_length(digest) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz
);

CREATE UNIQUE INDEX api_tokens_active_name ON api_tokens (name) WHERE revoked_at IS NULL;

CREATE TABLE reviews (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    pull_request_id bigint NOT NULL REFERENCES pull_requests (id),
    head_sha text NOT NULL,
    base_branch text NOT NULL,
    pushed_at timestamptz NOT NULL,
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'reviewed', 'void')),
    offered boolean NOT NULL DEFAULT true,
    material jsonb,
    attempts integer NOT NULL DEFAULT 0,
    last_claimed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (state <> 'pending' OR material IS NOT NULL)
);

CREATE UNIQUE INDEX reviews_one_pending ON reviews (pull_request_id) WHERE state = 'pending';
CREATE INDEX reviews_by_pull_request ON reviews (pull_request_id, id DESC);

CREATE TABLE review_claims (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    review_id bigint NOT NULL REFERENCES reviews (id),
    token_id bigint NOT NULL REFERENCES api_tokens (id),
    digest bytea NOT NULL UNIQUE CHECK (octet_length(digest) = 32),
    head_sha text NOT NULL,
    base_branch text NOT NULL,
    questions_version integer NOT NULL,
    claimed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    voided_at timestamptz
);

CREATE INDEX review_claims_by_review ON review_claims (review_id);
CREATE INDEX review_claims_by_token ON review_claims (token_id, expires_at);

CREATE TABLE verdicts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    review_id bigint NOT NULL REFERENCES reviews (id),
    claim_id bigint NOT NULL UNIQUE REFERENCES review_claims (id),
    report jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL
);

CREATE INDEX verdicts_by_review ON verdicts (review_id);
