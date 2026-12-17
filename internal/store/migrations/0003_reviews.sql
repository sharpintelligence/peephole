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
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'reviewed', 'void', 'impossible')),
    offered boolean NOT NULL DEFAULT true,
    material jsonb,
    obstacles jsonb NOT NULL DEFAULT '[]',
    sources text NOT NULL DEFAULT '',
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
    asked text[] NOT NULL,
    findings jsonb NOT NULL,
    incomplete_questions text[] NOT NULL DEFAULT '{}',
    submissions integer NOT NULL DEFAULT 0,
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
    pull_request_id bigint NOT NULL REFERENCES pull_requests (id),
    head_sha text NOT NULL,
    holds boolean NOT NULL,
    report jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    CHECK (holds = (report->>'recommendation' IS DISTINCT FROM 'merge' OR report->>'risk' IS NOT DISTINCT FROM 'high'))
);

CREATE INDEX verdicts_by_commit ON verdicts (pull_request_id, head_sha, holds DESC, id DESC);

CREATE FUNCTION refuse_merge_of_held_commit() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM 1 FROM pull_requests WHERE id = NEW.pull_request_id FOR UPDATE;
    IF EXISTS (SELECT 1 FROM verdicts WHERE pull_request_id = NEW.pull_request_id AND head_sha = NEW.head_sha AND holds) THEN
        RAISE EXCEPTION 'a reviewer holds commit %, which is final', NEW.head_sha
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER verdicts_after_a_hold
    BEFORE INSERT ON verdicts
    FOR EACH ROW WHEN (NOT NEW.holds) EXECUTE FUNCTION refuse_merge_of_held_commit();

CREATE TRIGGER reviews_after_a_hold
    BEFORE INSERT ON reviews
    FOR EACH ROW EXECUTE FUNCTION refuse_merge_of_held_commit();

CREATE FUNCTION refuse_verdict_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'verdicts are final: % refused', TG_OP
        USING ERRCODE = 'restrict_violation';
END;
$$;

CREATE TRIGGER verdicts_refuse_row_change
    BEFORE UPDATE OR DELETE ON verdicts
    FOR EACH ROW EXECUTE FUNCTION refuse_verdict_change();

CREATE TRIGGER verdicts_refuse_truncate
    BEFORE TRUNCATE ON verdicts
    FOR EACH STATEMENT EXECUTE FUNCTION refuse_verdict_change();
