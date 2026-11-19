-- Memberships of a person as its last verified token named them. A service
-- never names the groups of a person; team accounts are matched against these.
CREATE TABLE persons (
    subject text        PRIMARY KEY,
    groups  text[]      NOT NULL,
    seen_at timestamptz NOT NULL
);
