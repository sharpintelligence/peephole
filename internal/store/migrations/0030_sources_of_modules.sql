WITH gone AS (
    UPDATE reviews SET state = 'void', offered = false, material = NULL WHERE state IN ('pending', 'reviewed') RETURNING id)
UPDATE review_claims SET voided_at = clock_timestamp() WHERE voided_at IS NULL AND review_id IN (SELECT id FROM gone);

COMMENT ON COLUMN git_tag_proofs.object IS
    'What the tag pointed to when it was first used: as proof that an image is a rebuild of the same version, or as the tag of a release whose notes were read for a Go module. If it points to anything else now, neither counts. A build that does not know the second use must not have a Go module reviewed or count an approval of one.';

COMMENT ON COLUMN soak_ledger.content IS
    'What a registry served for the version. For the datasource github-releases it is a fingerprint of the release of a tool: the SHA-256 of the commit of its tag with the name, size and digest of each of its files. A build that takes it for pinned content must not use these rows. For the version "(repository)" it is the number GitHub gives the repository that the package names, for an action, a tool, or the Go modules of a repository on github.com, whose package is then owner/name. A second number means that the name changed hands. A build that does not record the number for a Go module must not decide about one.';
