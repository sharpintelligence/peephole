CREATE TABLE checksum_log_forks (
    id bigserial PRIMARY KEY,
    verifier text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('proof', 'marker')),
    head bytea NOT NULL,
    evidence text NOT NULL,
    seen_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (verifier, kind)
);

COMMENT ON TABLE checksum_log_forks IS
    'What was seen when the Go checksum database no longer continued the state saved in checksum_log_heads: the first record of each kind for each key. A proof holds every Go update until a person sets the key aside. A marker holds nothing. A build that ignores a proof must not decide about a Go module. Setting a key aside renames its rows here and in checksum_log_heads to the key followed by '' set aside '' and the time.';
COMMENT ON COLUMN checksum_log_forks.head IS
    'The saved signed state at that moment, as in checksum_log_heads.';
COMMENT ON COLUMN checksum_log_forks.evidence IS
    'Of a proof: both signed trees and the hashes that show that one does not continue the other. Of a marker: the saved state, and the tree the database served if the key signed it.';
