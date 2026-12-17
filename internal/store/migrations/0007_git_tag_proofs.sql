CREATE TABLE git_tag_proofs (
    repository text NOT NULL,
    tag text NOT NULL,
    object text NOT NULL CHECK (object <> ''),
    first_used_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (repository, tag)
);

UPDATE reviews SET state = 'void', offered = false, material = NULL WHERE state IN ('pending', 'reviewed');
