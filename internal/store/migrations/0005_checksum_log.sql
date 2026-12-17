CREATE TABLE checksum_log_heads (
    verifier text PRIMARY KEY,
    head bytea NOT NULL,
    saved_at timestamptz NOT NULL DEFAULT now()
);
