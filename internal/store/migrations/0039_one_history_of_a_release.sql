CREATE TABLE soak_ledger_merged AS
SELECT datasource, registry, package, CASE WHEN starts_with(version, 'v') THEN substr(version, 2) ELSE version END AS version, content,
    min(first_seen_at) AS first_seen_at, max(last_seen_at) AS last_seen_at, max(pushed_at) AS pushed_at, max(returned_at) AS returned_at
FROM soak_ledger
WHERE datasource = 'github-releases'
GROUP BY 1, 2, 3, 4, 5;

DELETE FROM soak_ledger WHERE datasource = 'github-releases';

INSERT INTO soak_ledger (datasource, registry, package, version, content, first_seen_at, last_seen_at, pushed_at, returned_at)
SELECT datasource, registry, package, version, content, first_seen_at, last_seen_at, pushed_at, returned_at
FROM soak_ledger_merged;

DROP TABLE soak_ledger_merged;

CREATE TABLE soak_ledger_gone_merged AS
SELECT datasource, registry, package, CASE WHEN starts_with(version, 'v') THEN substr(version, 2) ELSE version END AS version, content,
    min(first_seen_at) AS first_seen_at, max(last_seen_at) AS last_seen_at, max(returned_at) AS returned_at
FROM soak_ledger_gone
WHERE datasource = 'github-releases'
GROUP BY 1, 2, 3, 4, 5;

DELETE FROM soak_ledger_gone WHERE datasource = 'github-releases';

INSERT INTO soak_ledger_gone (datasource, registry, package, version, content, first_seen_at, last_seen_at, returned_at)
SELECT datasource, registry, package, version, content, first_seen_at, last_seen_at, returned_at
FROM soak_ledger_gone_merged;

DROP TABLE soak_ledger_gone_merged;

COMMENT ON COLUMN soak_ledger.version IS
    'The version. For the datasource pypi a version followed by the word file and a hash is one file of that version, the hash being the SHA-256 of its address on pypi.org. Such a file is missing if pypi.org has the version and no longer states the file, and it has a row for that only after it was seen there. The soak of a package starts no earlier than the return of its version, or the first sighting of a version that was missing before it, and than the return of every file its lock file names. A build that does not know this must not decide about a package of pypi.org. For the datasource github-releases the version is written without one v in front, however a workflow writes it, so that a release has one history. A build that files it as it is written must not decide about a tool.';
