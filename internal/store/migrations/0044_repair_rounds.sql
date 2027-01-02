-- A repair that fails its own checks goes back to an agent: the row is wanted
-- again and keeps its pull request and the commit to start from.
ALTER TABLE repairs ADD COLUMN rounds integer NOT NULL DEFAULT 0;
ALTER TABLE repairs DROP CONSTRAINT repairs_check1;
ALTER TABLE repairs ADD CONSTRAINT repairs_pull_request_known CHECK (pull_request IS NOT NULL OR state NOT IN ('proposed', 'leftover', 'closed'));
