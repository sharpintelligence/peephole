CREATE TABLE merge_requests (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    decision_id bigint NOT NULL,
    repository text NOT NULL,
    number integer NOT NULL,
    head_sha text NOT NULL,
    base_branch text NOT NULL,
    base_sha text NOT NULL CHECK (base_sha ~ '^[0-9a-f]{40}$'),
    policy_version text NOT NULL,
    migration boolean NOT NULL,
    reason text NOT NULL,
    evidence_url text NOT NULL,
    updates jsonb NOT NULL,
    state text NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'merged', 'refused', 'misplaced', 'abandoned')),
    attempts integer NOT NULL DEFAULT 1,
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_sent_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE UNIQUE INDEX merge_requests_one_open ON merge_requests (repository, number) WHERE state = 'open';
CREATE INDEX merge_requests_by_commit ON merge_requests (repository, head_sha, base_branch, id DESC);
CREATE INDEX merge_requests_by_pull_request ON merge_requests (repository, number, id DESC);

CREATE TABLE merge_answers (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    request_id bigint NOT NULL REFERENCES merge_requests (id),
    decision_id bigint NOT NULL,
    answered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    state text NOT NULL CHECK (state IN ('unanswered', 'merged', 'refused', 'misplaced', 'abandoned')),
    status integer NOT NULL DEFAULT 0,
    code text NOT NULL DEFAULT '',
    message text NOT NULL DEFAULT '',
    merge_commit_sha text NOT NULL DEFAULT '',
    merged_onto_sha text NOT NULL DEFAULT '',
    already_merged boolean NOT NULL DEFAULT false,
    by_somebody_else boolean NOT NULL DEFAULT false,
    migration boolean NOT NULL DEFAULT false
);

CREATE INDEX merge_answers_by_request ON merge_answers (request_id, id DESC);

CREATE FUNCTION refuse_merge_log_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'the log of merge requests is append-only: % refused', TG_OP
        USING ERRCODE = 'restrict_violation';
END;
$$;

CREATE FUNCTION check_merge_request() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF (NEW.repository, NEW.number, NEW.head_sha, NEW.base_branch, NEW.base_sha, NEW.policy_version, NEW.migration, NEW.reason, NEW.evidence_url, NEW.updates, NEW.requested_at)
            IS DISTINCT FROM (OLD.repository, OLD.number, OLD.head_sha, OLD.base_branch, OLD.base_sha, OLD.policy_version, OLD.migration, OLD.reason, OLD.evidence_url, OLD.updates, OLD.requested_at)
            OR OLD.state <> 'open' THEN
            RAISE EXCEPTION 'a merge request cannot be changed' USING ERRCODE = 'restrict_violation';
        END IF;
        IF NEW.attempts = OLD.attempts AND NEW.decision_id = OLD.decision_id THEN
            RETURN NEW;
        END IF;
    END IF;
    PERFORM 1 FROM decisions d
        WHERE d.id = NEW.decision_id AND d.repository = NEW.repository AND d.number = NEW.number AND d.head_sha = NEW.head_sha AND d.base_branch = NEW.base_branch
            AND d.outcome = 'merge' AND d.policy_version = NEW.policy_version AND d.expires_at > clock_timestamp() AND d.facts->>'searched_base' = NEW.base_sha
            AND (NEW.migration OR d.facts->'rollback'->>'result' = 'reversible' AND jsonb_array_length(coalesce(nullif(d.facts->'rollback'->'reasons', 'null'), '[]')) = 0)
            AND NOT EXISTS (SELECT 1 FROM decisions later WHERE later.repository = NEW.repository AND later.number = NEW.number AND later.id > NEW.decision_id);
    IF NOT FOUND THEN
        RAISE EXCEPTION 'decision % is no approval of this merge request', NEW.decision_id USING ERRCODE = 'restrict_violation';
    END IF;
    PERFORM refuse_held_commit(NEW.repository, NEW.head_sha);
    PERFORM 1 FROM decisions d JOIN verdicts v ON v.review_id = (d.verdict->>'review_id')::bigint JOIN reviews r ON r.id = v.review_id
            JOIN review_claims c ON c.id = v.claim_id JOIN api_tokens t ON t.id = c.token_id
        WHERE d.id = NEW.decision_id AND NOT v.holds AND v.repository = NEW.repository AND v.head_sha = NEW.head_sha AND v.expires_at > clock_timestamp()
            AND r.state = 'reviewed' AND t.revoked_at IS NULL
            AND NOT EXISTS (SELECT 1 FROM api_tokens other WHERE other.id = ANY (v.token_ids) AND other.revoked_at IS NOT NULL)
        FOR SHARE OF t, r;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'the verdict behind decision % does not count any more', NEW.decision_id USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER merge_requests_check
    BEFORE INSERT OR UPDATE ON merge_requests
    FOR EACH ROW EXECUTE FUNCTION check_merge_request();

CREATE TRIGGER merge_requests_refuse_delete
    BEFORE DELETE ON merge_requests
    FOR EACH ROW EXECUTE FUNCTION refuse_merge_log_change();

CREATE TRIGGER merge_requests_refuse_truncate
    BEFORE TRUNCATE ON merge_requests
    FOR EACH STATEMENT EXECUTE FUNCTION refuse_merge_log_change();

CREATE TRIGGER merge_answers_refuse_row_change
    BEFORE UPDATE OR DELETE ON merge_answers
    FOR EACH ROW EXECUTE FUNCTION refuse_merge_log_change();

CREATE TRIGGER merge_answers_refuse_truncate
    BEFORE TRUNCATE ON merge_answers
    FOR EACH STATEMENT EXECUTE FUNCTION refuse_merge_log_change();
