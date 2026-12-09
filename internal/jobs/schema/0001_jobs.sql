CREATE TABLE jobs (
    scan_id    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    registry   text NOT NULL,
    repository text NOT NULL,
    reference  text NOT NULL,
    digest     text NOT NULL,
    platform   text NOT NULL,
    scanners   text[] NOT NULL DEFAULT '{grype,trivy}',
    state      text NOT NULL DEFAULT 'QUEUED'
               CHECK (state IN ('QUEUED', 'RUNNING', 'DONE', 'FAILED')),
    attempt    integer NOT NULL DEFAULT 0,
    -- Of the last claim, until the sweeper takes the job away.
    lease_token uuid,
    stage       text NOT NULL DEFAULT '',

    syft_version  text NOT NULL DEFAULT '',
    grype_version text NOT NULL DEFAULT '',
    trivy_version text NOT NULL DEFAULT '',

    created_at        timestamptz NOT NULL DEFAULT now(),
    last_requested_at timestamptz NOT NULL DEFAULT now(),
    last_queued_at    timestamptz NOT NULL DEFAULT now(),
    claimed_at        timestamptz,
    not_before        timestamptz,
    lease_expires_at  timestamptz,
    scan_deadline_at  timestamptz,
    abandon_at        timestamptz,
    ended_at          timestamptz,
    expires_at        timestamptz,

    -- Bytes, so that nothing taken from an image can be refused by the type.
    result   bytea,
    sbom_key text NOT NULL DEFAULT '',

    CONSTRAINT jobs_result_only_when_done CHECK ((state = 'DONE') = (result IS NOT NULL))
);

-- One unended job for each thing that can be asked for.
CREATE UNIQUE INDEX jobs_unended_target
    ON jobs (registry, repository, reference, digest, platform, scanners)
    WHERE state IN ('QUEUED', 'RUNNING');

CREATE INDEX jobs_queue ON jobs (created_at, scan_id) WHERE state = 'QUEUED';
-- For the sweeper, which runs often.
CREATE INDEX jobs_running ON jobs (abandon_at) WHERE state = 'RUNNING';
CREATE INDEX jobs_expiry ON jobs (expires_at) WHERE expires_at IS NOT NULL;

CREATE TABLE requests (
    id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    scan_id            uuid NOT NULL REFERENCES jobs ON DELETE CASCADE,
    correlation_id     text NOT NULL,
    correlation_source text NOT NULL,
    caller             text NOT NULL,
    arrived_at         timestamptz NOT NULL DEFAULT now(),
    started            boolean NOT NULL
);

CREATE INDEX requests_job ON requests (scan_id);
