COMMENT ON COLUMN reviews.sources IS
    'Which release sources the material was collected with: a digest of release_sources, after "not github.com, " where the GitHub that is asked is not github.com. Without that mark the name of an image on ghcr.io counted as its source. A build that does not set the mark must not collect material or use a review with it.';
