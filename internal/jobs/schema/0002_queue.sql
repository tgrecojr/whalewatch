-- Who started a job, for a caller's share of the queue.
ALTER TABLE jobs ADD COLUMN started_by text NOT NULL DEFAULT '';

UPDATE jobs SET started_by = requests.caller
FROM requests WHERE requests.scan_id = jobs.scan_id AND requests.started;

CREATE INDEX jobs_unended_starter ON jobs (started_by) WHERE state IN ('QUEUED', 'RUNNING');

-- When queue.depth was last logged, so that one sweeper logs it in each interval.
CREATE TABLE queue_report (
    only_row    boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    reported_at timestamptz NOT NULL
);

INSERT INTO queue_report (reported_at) VALUES ('-infinity');

-- For the cluster's autoscaler, which reads it with a role that may do nothing
-- else. Its name and columns are a contract: they do not change.
CREATE VIEW queue_depth AS
SELECT count(*) FILTER (WHERE state = 'QUEUED')  AS queued,
       count(*) FILTER (WHERE state = 'RUNNING') AS running,
       count(*)                                  AS unended
FROM jobs
WHERE state IN ('QUEUED', 'RUNNING');
