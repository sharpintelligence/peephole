CREATE TABLE failing_examinations (
    repository text NOT NULL,
    number integer NOT NULL CHECK (number > 0),
    head_sha text NOT NULL,
    base_branch text NOT NULL,
    failing_since timestamptz NOT NULL,
    described_at timestamptz NOT NULL CHECK (described_at >= failing_since),
    steps text[] NOT NULL,
    causes text[] NOT NULL CHECK (cardinality(causes) = cardinality(steps)),
    PRIMARY KEY (repository, number)
);

COMMENT ON TABLE failing_examinations IS
    'Open pull requests whose facts could not all be gathered at the last examination, and since when that has been so at every examination of the same commit on the same base branch. After more than 24 hours the decision needs a person. The row goes with the first examination without a failure. steps and causes say what failed at described_at. A build that does not know the table leaves such an update on hold.';
