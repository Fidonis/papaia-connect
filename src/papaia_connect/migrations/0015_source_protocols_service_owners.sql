-- Document sources: the server kind of a WebDAV target, and accounts that
-- belong to a service account of the platform (`service:<account>`) instead
-- of a person or a team.
ALTER TABLE targets ADD COLUMN kind text NOT NULL DEFAULT ''
    CHECK (
        (protocol = 'webdav' AND kind IN ('nextcloud', 'owncloud', 'sharepoint'))
        OR (protocol <> 'webdav' AND kind = '')
    );

ALTER TABLE accounts DROP CONSTRAINT accounts_owner_check;
ALTER TABLE accounts ADD CONSTRAINT accounts_owner_check
    CHECK (owner ~ '^(person|group|service):.+$');
