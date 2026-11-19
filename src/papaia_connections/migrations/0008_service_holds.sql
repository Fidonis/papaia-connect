-- A service that reached for credentials of more persons than allowed within
-- an hour is held until an administrator releases it.
CREATE TABLE service_holds (
    service text        PRIMARY KEY,
    since   timestamptz NOT NULL DEFAULT now(),
    reason  text        NOT NULL
);
GRANT SELECT, INSERT, DELETE ON service_holds TO connections_app;

-- A person's view of the uses of their accounts.
CREATE INDEX journal_uses_by_person ON journal ((facts->>'person'), seq)
    WHERE kind = 'account.used';
