-- One row for each commit of an update that an agent is asked to repair. It is
-- the proof that a pull request on peephole's own branch is peephole's work.
CREATE TABLE repairs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    repository text NOT NULL,
    number integer NOT NULL,
    head_sha text NOT NULL,
    base_branch text NOT NULL,
    title text NOT NULL,
    reasons jsonb NOT NULL CHECK (jsonb_typeof(reasons) = 'array' AND jsonb_array_length(reasons) > 0),
    state text NOT NULL DEFAULT 'wanted' CHECK (state IN ('wanted', 'given-up', 'outdated', 'proposed', 'leftover', 'closed')),
    attempts integer NOT NULL DEFAULT 0,
    detail text NOT NULL DEFAULT '',
    commit_sha text NOT NULL DEFAULT '',
    pull_request integer,
    wanted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    ended_at timestamptz,
    CHECK ((state = 'wanted') = (ended_at IS NULL)),
    CHECK ((state IN ('proposed', 'leftover', 'closed')) = (pull_request IS NOT NULL)),
    CHECK ((commit_sha <> '') = (pull_request IS NOT NULL))
);

CREATE UNIQUE INDEX repairs_by_head ON repairs (repository, number, head_sha) WHERE state NOT IN ('leftover', 'closed');
CREATE INDEX repairs_by_update ON repairs (repository, number, title);
CREATE INDEX repairs_wanted ON repairs (id) WHERE state = 'wanted';
CREATE INDEX repairs_standing ON repairs (repository, number) WHERE state IN ('proposed', 'leftover');
