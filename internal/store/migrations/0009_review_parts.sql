ALTER TABLE review_claims
    ADD COLUMN part text NOT NULL DEFAULT '',
    ADD COLUMN parts text[] NOT NULL DEFAULT '{}',
    ADD COLUMN report jsonb;

ALTER TABLE verdicts ADD COLUMN token_ids bigint[] NOT NULL DEFAULT '{}';
