ALTER TABLE review_claims
    ADD COLUMN part text NOT NULL DEFAULT '',
    ADD COLUMN parts text[] NOT NULL DEFAULT '{}',
    ADD COLUMN report jsonb;

ALTER TABLE verdicts ADD COLUMN token_ids bigint[] NOT NULL DEFAULT '{}';

CREATE OR REPLACE FUNCTION check_new_verdict() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.holds THEN
        PERFORM pg_advisory_xact_lock(hashtextextended(NEW.repository || ' ' || NEW.head_sha, 0));
        RETURN NEW;
    END IF;
    PERFORM refuse_held_commit(NEW.repository, NEW.head_sha);
    IF EXISTS (
        SELECT 1 FROM review_claims claim CROSS JOIN unnest(claim.parts) AS needed
        WHERE claim.id = NEW.claim_id AND needed <> claim.part AND NOT EXISTS (
            SELECT 1 FROM review_claims other JOIN api_tokens token ON token.id = other.token_id
            WHERE other.review_id = claim.review_id AND other.part = needed AND other.report IS NOT NULL
                AND token.revoked_at IS NULL AND token.id = ANY (NEW.token_ids))
    ) THEN
        RAISE EXCEPTION 'not every part of the release notes has an approval that this verdict names'
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$;
