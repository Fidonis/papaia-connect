-- Target `m365`: Microsoft applications, the account that points to one, and
-- the count of signatures. Nothing here is secret: the keys live in the key
-- service (0016), the account holds no credentials.
CREATE TABLE m365_applications (
    id               text        PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9-]{0,39}$'),
    tenant_id        text        NOT NULL CHECK (tenant_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    client_id        text        NOT NULL CHECK (client_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    target_id        text        NOT NULL REFERENCES targets (id),
    cloud            text        NOT NULL DEFAULT 'worldwide' CHECK (cloud = 'worldwide'),
    assertion_format text        NOT NULL DEFAULT 'PS256' CHECK (assertion_format IN ('PS256', 'RS256')),
    created_by       text        NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, client_id)
);
GRANT SELECT, INSERT, UPDATE ON m365_applications TO connect_app;

-- An account of the target m365 points to an application and names the
-- mailboxes the customer released (JSON text, stored and handed over, not read).
ALTER TABLE accounts ADD COLUMN application text REFERENCES m365_applications (id);
ALTER TABLE accounts ADD COLUMN resources text NOT NULL DEFAULT '';
CREATE INDEX accounts_application ON accounts (application) WHERE application IS NOT NULL;

-- One row per attempt to sign, counted before the key service is asked, so a
-- failed call counts too. Old rows are removed by the writer.
CREATE TABLE m365_signatures (
    id              bigserial   PRIMARY KEY,
    application     text        NOT NULL,
    service_account text        NOT NULL,
    at              timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX m365_signatures_application ON m365_signatures (application, at);
CREATE INDEX m365_signatures_caller ON m365_signatures (service_account, at);
GRANT SELECT, INSERT, DELETE ON m365_signatures TO connect_app;
GRANT USAGE ON SEQUENCE m365_signatures_id_seq TO connect_app;

-- Which signatures an owning service may list (jti and time of its account).
CREATE INDEX journal_m365_signatures ON journal ((facts->>'account'), seq)
    WHERE kind = 'account.used' AND facts ? 'jti';
