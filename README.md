# papaia Connections

Connection registry of the papaia platform: a person, a team or the
company adds an account for a mail server, a calendar, a database or another
target once, and every service of the platform may use it within the same
rights.

- **Approved targets.** An administrator sets up a target (protocol, host,
  port, highest data class, groups that may use it). Whether a second person
  approves it is the platform's four-eyes setting (see
  [Four-eyes rule](#four-eyes-rule)).
- **Accounts.** A person adds an own account on an approved target without
  further approval. Team and company accounts belong to a group.
- **Credentials** are write-only. At rest every account has its own AES-256-GCM
  data key, bound to account and target and wrapped by a key provider: key
  files (RFC 5649 key wrap), the Transit engine of OpenBao, or a hardware
  security module over PKCS#11. A service gets them only sealed with hybrid post-quantum HPKE
  (ML-KEM-1024 with P-384, HKDF-SHA384, AES-256-GCM) to a key valid for one
  call, together with the destination, its nonce and a 60 s expiry.
- **Limits.** Bodies up to 16 KiB, at most 8 secret fields of 4 KiB each;
  each service has its own rate on the use endpoints (429 beyond it).
- **TLS 1.3 only** on the own port, mutual TLS with `CONNECTIONS_TLS_CLIENT_CA`.
  Hybrid post-quantum key exchange needs OpenSSL 3.5 or later in the image.
- **Journal.** Hash chain with the time of each entry and an HMAC-SHA384 under
  a key outside the database; triggers refuse UPDATE, DELETE and TRUNCATE;
  the service role may only read and append (see [Installation](#installation)). `python -m
  papaia_connections.main verify-journal` checks chain and marks.
  Each entry names who acted: a person by the subject of her token, or a
  service by its service account from the naming register of papaia-kit
  (`svc-<module>-<purpose>` or a registered existing name such as
  `flow-control`). A use with the person's own token names the person; a use
  with the service's own token names the service account of the client the
  token was issued to, and a hold of the brake the account whose call
  tripped it. The audit row carries the same account as `service_account`.
  Every client in `CONNECTIONS_SERVICE_CLIENTS` must be a registered service
  account of its service's module and every gate in
  `CONNECTIONS_DELEGATE_CLIENTS` a registered client with token exchange,
  otherwise the registry does not start; a token of any other client is
  refused (401). No field of a request names an account.
- **The person's own token.** A service's gate exchanges the person's
  standing grant for a token meant only for the registry
  (`CONNECTIONS_DELEGATE_CLIENTS`); the person then comes from the token, not
  from the request. Without it a service needs a mandate: choosing a service
  creates one, it ends after `CONNECTIONS_MANDATE_DAYS` unless the person is
  active, and the person can end it (`/api/v1/me/mandates`). An ended mandate
  stays ended: the person's later requests and uses with her own token do
  not renew it, and saving the same choice of services does not bring it
  back. Only removing the service from the account and choosing it again
  gives a new mandate (one journal entry `account.services` and one audit
  row per change). Migration `0012` marks mandates ended before it existed
  as ended from the journal. Under `kritis`
  mandates end within 30 days and a service with a gate never works without
  the person's token. Decision record:
  [ADR 0002](docs/adr/0002-hand-over-as-person.md).
- **Write-once copy of the journal.** `python -m papaia_connections.main
  export-journal` copies the entries after the last copied one as a batch
  (one JSON object per line) to an S3-compatible bucket with object lock
  (retention COMPLIANCE, `CONNECTIONS_WORM_RETENTION_DAYS`, default 180, see
  [Journal retention and personal data](#journal-retention-and-personal-data)) and
  to a directory (`CONNECTIONS_WORM_DIR`, files read-only, never replaced).
  A batch is named after its first and last sequence number and the digest
  of its last entry. Only a journal whose chain and marks hold is copied; a
  bucket without object lock, or one that drops the retention, is refused.
  The position per target is kept in the database and only moves forward.
  `verify-export` reads every batch back and checks names, gap-free chain,
  marks and that the database still holds the same entries.
  `export-journal --every 300` (or `CONNECTIONS_WORM_EVERY_S`) keeps the
  export running: a run now and then every interval (varied by up to 10 %),
  one exporter at a time across all replicas (advisory lock), a failed run is
  logged (`journal export failed target=… reason=…`) and retried in the next
  one. `CONNECTIONS_WORM_MAX_FAILURES` failed runs in a row end the process
  with exit 1, so the service manager restarts it and the alert sees it.
  SIGTERM ends it after the current run.
  Without any `CONNECTIONS_WORM_*` storage the interval copy is switched
  off: it says so and ends with exit 0. Under `kritis` the copy is required
  and the same case ends with exit 1.
- **Brake and transparency.** A service asking for credentials of more distinct
  persons within an hour than `CONNECTIONS_USE_PERSONS_PER_HOUR` (500) is held
  until an administrator releases it; every person can list when which service
  used their accounts (`GET /api/v1/me/uses`).
- **Profile `kritis`** (`CONNECTIONS_PROFILE=kritis`) for critical
  infrastructure: four eyes always, no target without TLS, a key service
  instead of key files, no automatically created keys, mutual TLS required.
- **Use per service.** The owner decides which services of the platform may
  use an account; by default all of them. Every hand-over is recorded without
  its value.

- **Hardware security module** (`CONNECTIONS_KEY_PROVIDER=pkcs11`, extra
  `hsm`): an AES-256 master key generated in the token, never extractable,
  wraps the data keys with RFC 5649 key wrap when the token shows on a
  throw-away key that its mechanism produces exactly that, else with AES-GCM
  bound to the account. The journal marks are HMAC-SHA384 in the token; a
  token without that mechanism is refused. Settings `CONNECTIONS_PKCS11_*`
  in `.env.example`; `make test-hsm` runs the tests against SoftHSM2 in a
  container.
- **Key ceremony for the token.** `python -m papaia_connections.main
  init-pkcs11-keys` generates the master key and the journal key in the
  token named by `CONNECTIONS_PKCS11_*` (sensitive, never extractable, token
  objects) and prints only their labels and key ids. If either label exists
  in the token, nothing is created; a key is never replaced. In the profile
  `kritis` the service never creates keys itself, so this command is the step
  of the ceremony that makes them. The ceremony around it is organisational:
  the token is initialised and its security officer PIN split M-of-N among
  key custodians (for example with the token's own tooling or a vault of
  sealed envelopes); M custodians are present to log in, run this command
  once and witness its output; the user PIN goes to the PIN file of the
  service (mode 0600) and is changed afterwards; the record of the ceremony
  lists who was present, the token serial and the key ids printed.

## Installation

Within papaia, the core's optional profile `connections` (setup option
`--connections`) runs the registry, its init container and its database with
the settings below, the certificates of the platform PKI and the backup of
database and key volume together; see the core's README. This section
describes a stand-alone installation with Docker Compose.

The registry uses two database logins and an init container:

- **The owner of the schema** (`CONNECTIONS_MIGRATE_DB_URL`) is used only by
  the one-shot init container `connections-migrate`
  (`python -m papaia_connections.main migrate`). It applies the migrations
  and makes the service's login a member of `connections_app`, then ends.
- **The service's own login** (`CONNECTIONS_DB_URL`) gets data rights only:
  the journal for reading and appending, and one function that sets the
  database's four-eyes setting. It cannot create, alter or drop a table, nor
  switch off a trigger. Create it once as the database administrator, with no
  further attributes: `CREATE ROLE connections_service LOGIN PASSWORD '…';`.
  It must not hold `CREATE` on the schema `public` (the default from
  PostgreSQL 15 on).

The running service never sees the owner's login. It refuses to start when
`CONNECTIONS_MIGRATE_DB_URL` is set in its environment, when its login could
change the schema (owner, superuser, `CREATEROLE` or `CREATE` on the schema),
or when a migration is missing; `migrate` refuses equal logins. For
development only, `CONNECTIONS_DEV_OWNER_LOGIN=true` lets one login do both,
with a warning at every start; the profile `kritis` refuses the flag. The
messages name the setting, never a URL or a password.

**1. Pick the image by digest** and check its signature first (see
[Verifying the image](#verifying-the-image)). `CONNECTIONS_IMAGE` names version
and digest, never a tag alone:
`ghcr.io/fidonis/papaia-connections:0.1.0@sha256:<digest of the release>`.

**2. Passwords** of the two logins go into two files in a directory only the
operator can enter; the files stay readable for the database user inside the
container:

```sh
mkdir -p secrets && chmod 700 secrets
openssl rand -hex 32 > secrets/connections-owner-db-password
openssl rand -hex 32 > secrets/connections-service-db-password
chmod 644 secrets/*
```

`.env` (mode 0600) carries the same two values as
`CONNECTIONS_OWNER_DB_PASSWORD` (for the init container) and
`CONNECTIONS_SERVICE_DB_PASSWORD` (for the service), and `CONNECTIONS_IMAGE`.

**3. The service login** is created once, on the empty database, by
`initdb/10-service-login.sh` (mode 0755); psql reads the password from the
secret file itself, so it is in no variable and no argument:

```sh
#!/usr/bin/env bash
set -euo pipefail
psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER}" --dbname "${POSTGRES_DB}" <<'SQL'
\set pw `cat /run/secrets/connections-service-db-password`
CREATE ROLE connections_service LOGIN PASSWORD :'pw';
SQL
```

**4. Compose file.** Each login reaches only the container that uses it:

```yaml
services:
  connections-db:
    image: postgres:18.3
    environment:
      POSTGRES_DB: connections
      POSTGRES_USER: connections_owner
      POSTGRES_PASSWORD_FILE: /run/secrets/connections-owner-db-password
    secrets:
      - connections-owner-db-password
      - connections-service-db-password
    volumes:
      - connections-db:/var/lib/postgresql
      - ./initdb:/docker-entrypoint-initdb.d:ro
    healthcheck:
      test: ["CMD", "pg_isready", "-U", "connections_owner", "-d", "connections"]
  connections-migrate:
    image: ${CONNECTIONS_IMAGE}
    command: ["migrate"]
    restart: "no"
    environment:
      CONNECTIONS_MIGRATE_DB_URL: postgresql://connections_owner:${CONNECTIONS_OWNER_DB_PASSWORD}@connections-db:5432/connections
      CONNECTIONS_DB_URL: postgresql://connections_service@connections-db:5432/connections
    read_only: true
    security_opt: [no-new-privileges:true]
    cap_drop: [ALL]
    depends_on:
      connections-db:
        condition: service_healthy
  connections:
    image: ${CONNECTIONS_IMAGE}
    restart: unless-stopped
    environment:
      CONNECTIONS_DB_URL: postgresql://connections_service:${CONNECTIONS_SERVICE_DB_PASSWORD}@connections-db:5432/connections
      CONNECTIONS_OIDC_ISSUER: ${CONNECTIONS_OIDC_ISSUER}
      CONNECTIONS_PLATFORM_CATALOG: /etc/papaia/platform/services.json
    volumes:
      - connections-keys:/var/lib/connections/keys
      - ./platform/services.json:/etc/papaia/platform/services.json:ro
    read_only: true
    tmpfs:
      - /tmp:size=16m,mode=1777,noexec,nosuid,nodev
    security_opt: [no-new-privileges:true]
    cap_drop: [ALL]
    depends_on:
      connections-migrate:
        condition: service_completed_successfully
secrets:
  connections-owner-db-password:
    file: ./secrets/connections-owner-db-password
  connections-service-db-password:
    file: ./secrets/connections-service-db-password
volumes:
  connections-db:
  connections-keys:
```

The image runs as user 10001 without root, with a read-only file system, no
capabilities and `no-new-privileges`. The init container reads only the
login name of `CONNECTIONS_DB_URL`, so it needs no password of the service.
The remaining settings (clients, TLS, key provider, audit delivery, journal
copy) are in [`.env.example`](.env.example); TLS with client certificates is
required in the profile `kritis`. The steps for operators (German):
[`docs/betrieb/datenbank-anmeldungen.md`](docs/betrieb/datenbank-anmeldungen.md).

## Upgrade

1. Read the CHANGELOG of every version in between and take a backup (see
   [Backup and restore](#backup-and-restore)).
2. Check the signature of the new image and set `CONNECTIONS_IMAGE` to its
   version and digest.
3. `docker compose up -d`. The init container runs first and applies the new
   migrations as the owner of the schema; the service waits for it and does
   not start on a schema with a missing or changed migration.
4. Check: `docker compose logs connections-migrate` names the applied
   migrations, and `docker compose run --rm --no-deps connections
   verify-journal` reports an intact journal.

**Rollback.** Migrations only move forward, and an older image does not
notice a newer schema. To go back, stop the registry, restore the backup taken
in step 1 (database and key volume) and set `CONNECTIONS_IMAGE` to the
previous digest. Uses and changes after the backup are lost from the registry;
their audit rows stay with the audit service.

## Backup and restore

The database holds the sealed credentials and the wrapped data keys; the key
volume `connections-keys` holds the master keys and the journal key. Neither
is of use without the other, so both are always saved and restored together,
from the same moment. With the key provider `openbao` or `pkcs11` the master
key stays in the key service or the token: back it up there by its own
procedure and keep the volume with the database all the same.

**Backup.** Stop the registry, so no write and no key change falls between the
two copies, and start it again afterwards:

```sh
docker compose stop connections
docker compose exec -T connections-db \
  pg_dump --username connections_owner --dbname connections --format custom \
  > connections-db.dump
docker compose run --rm --no-deps -T --entrypoint tar connections \
  -C /var/lib/connections/keys -cf - . > connections-keys.tar
docker compose start connections
```

Both files hold secrets: keep them encrypted and apart from the database
password files. Do not run `rotate-keys` between a backup and its restore
check; it removes master key files that the older dump still needs.

**Restore** into an installation with new, empty volumes and the same
password files:

```sh
docker compose up -d connections-db
docker compose run --rm connections-migrate
docker compose exec -T connections-db \
  pg_restore --username connections_owner --dbname connections \
  --clean --if-exists --single-transaction < connections-db.dump
docker compose run --rm --no-deps -T --entrypoint tar connections \
  -C /var/lib/connections/keys -xf - < connections-keys.tar
docker compose run --rm --no-deps connections verify-journal
docker compose up -d connections
```

The init container creates the roles of the schema before the dump replaces
its objects. `verify-journal` checks chain and marks with the restored journal
key; afterwards let a service use one account once, which opens a credential
with the restored master key.

The same steps for operators (German):
[`docs/betrieb/sicherung-und-aktualisierung.md`](docs/betrieb/sicherung-und-aktualisierung.md).

## Verifying the image

Images are published only for a tag `vX.Y.Z`, as
`ghcr.io/fidonis/papaia-connections:X.Y.Z`, and signed with cosign on their
digest. The public key `cosign.pub` is attached to every release of this
repository. Check an image by digest before you run it:

```sh
cosign verify --key cosign.pub \
  ghcr.io/fidonis/papaia-connections@sha256:<index digest>
cosign verify-attestation --key cosign.pub --type cyclonedx \
  ghcr.io/fidonis/papaia-connections@sha256:<platform manifest digest>
```

The first command checks the signature of the multi-platform index; the
second the CycloneDX SBOM attached to the manifest of one platform (`docker
buildx imagetools inspect` lists the manifests). Inside the image,
`/usr/share/licenses/papaia-connections/` holds the license, the third-party
list, the package list of the base image and the license texts.

## Release

The steps for whoever cuts a release; the tag itself is pushed by hand.

1. The version in `pyproject.toml` and the `ARG VERSION` default of the
   Dockerfile name the release, the CHANGELOG has a dated section for it, and
   every decision record and exception is accepted and countersigned.
   `uv run --locked python ci/release.py check --tag vX.Y.Z` checks all of
   this.
2. Build the release commit on a clean tree, `make image VERSION=X.Y.Z`, and
   read the index digest: `jq -r '."containerimage.digest"'
   dist/image-metadata.json`. Builds are reproducible (base images by digest,
   locked packages, timestamps of the commit), so a second build, on another
   machine as well, gives the same digest.
3. Record it in the annotated tag and push the tag:
   `git tag -a vX.Y.Z -m "papaia-connections X.Y.Z" -m "Image-Digest: sha256:<hex>"`.
4. The job publish runs after every other job passed: it repeats the check of
   step 1, builds the image without pushing and stops when the digest differs
   from the recorded one. Only then it pushes the same build, compares the
   pushed digest once more, signs it and attaches the SBOM of each platform.
   `dist/published.txt` names image, version and digest.
5. Pin the published digest in the core and attach `cosign.pub` to the
   release.

Every release is gated by the joint test of the platform core, papaia Me and
papaia Connections on their release candidates. [Traceability](docs/traceability.md)
lists the requirements the registry answers for with the test that proves each
and cites the passing joint run (run id, date, result, the sha256 of its
report and the candidate commits); `make check-traceability` checks it.

## Four-eyes rule

Whether a second person approves a new target is one setting of the platform,
`approvals.four_eyes` (`on`/`off`, default `off`), which the core publishes in
its catalog `platform/services.json`. The registry reads the catalog with the
kit's reader (`CONNECTIONS_PLATFORM_CATALOG`, default
`/etc/papaia/platform/services.json`, mounted read-only) and keeps no setting
of its own; a change takes effect within 60 s.

- **`off`:** the proposing administrator's own approval suffices. Its audit
  row (`propose_target` or `approve_target`) carries
  `"selbstfreigabe": true` in `detail`.
- **`on`:** a second person approves: another administrator or a holder of
  the platform role `papaia-confirm`, who then also sees the waiting targets.
  The proposer's own approval is refused with `CONNECTIONS-FOUR-EYES` (409).
- **Profile `kritis`, or no valid catalog:** four eyes are on, whatever the
  catalog says.
- **Database.** The setting `settings.four_eyes` follows the catalog at the
  start and every 15 s. The service's own login writes it through one
  function of the owner (`set_four_eyes(boolean)`, `SECURITY DEFINER`, fixed
  `search_path`), the only right it has on that table; each change leaves a
  `config_changed` row. A trigger refuses an approval by the proposer while
  it is on, also for a direct write to the table.

## Catalog entry

The registry is the catalog entry `connections` of the platform (kind `rest`,
audience `papaia-connections`, contract generation 9):
[`deploy/catalog/exposes.yaml`](deploy/catalog/exposes.yaml). The core keeps
the file as the `exposes.yaml` of its profile `connections`. Each route is one
operation of the entry; a test compares both, and `make check-manifest` runs
the manifest suite of papaia-kit over the file. The entry also declares the
role `connections-admin`, the two volumes, where secrets are kept
(`storage.secrets`), the stored personal data and the exit export. The sealed
hand-over (`hand-over/v3`) stays a contract of its own: `use_account` returns
the sealed form, and services open it with the client of this package
(`papaia_connections.client`), never with code of their own.

A request body holds the fields of its operation only; an unknown field is
refused with `CONNECTIONS-INVALID`.

## Journal retention and personal data

The catalog entry declares the personal data the registry stores
(`storage.categories`): `accounts`, `journal`, `persons` (subject and groups
of the last verified token of a person, for the rights check and group
accounts; kept until the operator removes the person) and `mandates`
(account, service, expiry and end of a mandate, as proof of the person's
consent to the use by a service; kept until the account is deleted or the
service is removed from the account, erased with them; an ended mandate stays
recorded with its end (`ended_at`) as proof of the person's decision). The German operator page
[Aufbewahrung des Journals](docs/betrieb/journal-aufbewahrung.md) says the
same for operators.

**Retention of the journal: 180 days by default.** Reason: tracing the use
of stored credentials, including misuse noticed late, across one half-yearly
audit cycle. A record of access is not a commercial or tax record, so no longer
statutory term applies to it. A longer term is the operator's decision with a
documented reason.

**Write-once copy.** `CONNECTIONS_WORM_RETENTION_DAYS` (default 180) is the
retention of each batch in the bucket. A larger value is accepted and is the
operator's decision; zero, negative and non-numeric values are refused. Set it
before the first export: the retention mode COMPLIANCE cannot be shortened
later, not even by the bucket owner, so every batch already written keeps the
term it was written with. Lowering the setting changes only later batches.

**After the term.** Entries are chained and are not removed one by one. A
section of the chain is closed by a checkpoint entry that holds the sequence
number, digest and HMAC of the last removed entry, the number of removed
entries and the date; then the entries before the checkpoint are removed from
the database. `verify-journal` starts at the newest checkpoint. The batches of
the write-once copy expire by their own retention. The automatic truncation
comes with a later version, within 90 days after this release; until then
nothing is removed from the journal automatically.

**Persons who left.** A person deletes her own accounts herself; once she has
left, the operator removes her with
`python -m papaia_connections.main remove-person SUBJECT`, run with the
owner's login (`CONNECTIONS_MIGRATE_DB_URL`) like `migrate`, after the person
is disabled at the identity provider. Without `--confirm` it is a dry run
that prints counts per kind and account ids, never a credential, label or user
name; `--confirm --operator NAME --reason TEXT` removes. It removes her own
accounts with their credentials (encrypted record and wrapped data key) and
mandates, the team accounts she added in a group no other known person is a
member of, and her entry in `persons`. **Rule for team accounts:** a team
account stays when another known person (one whose token the registry has
checked) is a member of its group, and a team account someone else added is
never removed; the dry run names the accounts that stay. The removal, one
journal entry `person-removed` (subject, counts, removed account ids,
operator, reason) and one audit row (`config_changed`, writer
`papaia-connections/remove-person`) commit together. Afterwards a service
asking for that person is refused with `CONNECTIONS-FORBIDDEN` and nothing is
decrypted, while the journal holds the entry and the person has not signed in
again. A second run finds nothing, writes nothing and exits 0; a subject that
does not match the pattern is refused. The steps for operators (German):
[`docs/betrieb/ausgeschiedene-personen.md`](docs/betrieb/ausgeschiedene-personen.md).

**Controller and legal basis.** The operator of the installation is the
controller of this processing. The statement names Art. 6(1)(f) GDPR as a
template: for it, the operator documents the balancing of interests. For
employee data the operator checks Art. 6(1)(b) GDPR or § 26 BDSG as the legal
basis. The operator keeps the processing in the record of processing
activities (Art. 30 GDPR). The legal assessment stays with the operator.

## Error answers

Every refusal and failure, including an unknown route or method, answers with
the error envelope of the platform: `error.v1` of papaia-kit as
`application/problem+json`.

```json
{
  "type": "https://schemas.papaia.dev/errors/forbidden_or_not_found",
  "title": "...",
  "status": 403,
  "code": "CONNECTIONS-CONSENT-MISSING",
  "class": "forbidden_or_not_found",
  "message": "...",
  "hint": "...",
  "correlation_id": "0192f5d4-7c1e-7a3b-9f00-c0ffee000001",
  "retryable": false
}
```

- `code` is the registry's code as before; clients that read it need no
  change. `class` is the class of that code in the error list of the kit.
- `title`, `message` and `hint` come from the message catalog of the kit, in
  German, or in English when `Accept-Language` asks for it. They never carry
  a target, an account, a credential or the detail of a refusal; a client
  shows a person the text it rebuilds from `code` and `class`.
- `correlation_id` is the id of the request, the same as in the header
  `X-Papaia-Correlation-Id` and in the audit row.
- The status follows the class: `CONNECTIONS-FOUR-EYES` and
  `CONNECTIONS-TARGET-NOT-APPROVED` answer 403, `CONNECTIONS-TOO-LARGE` 422,
  `CONNECTIONS-SERVICE-HELD` 429 (`budget_exceeded`, not retryable),
  `CONNECTIONS-RATE` 429 with `Retry-After`, failures of the key provider, TLS
  and journal 503, an unexpected failure 500 (`CONNECTIONS-ERROR`).

`make check-error-codes` (part of `make lint` and of the conformance job)
fails when the server code holds a `CONNECTIONS-*` code that is not in the
error list of the kit.

## Use by a service, without viewing

A service of the platform uses an account through the client of this package
and never sees more of it than one connection needs:

```python
from papaia_connections.client import ConnectionsClient, ConnectionsError

client = ConnectionsClient(http, token, service="flow")
try:
    async with client.use(person, account_id, correlation_id=run_id) as credentials:
        await connect(
            credentials.account.host,
            credentials.account.port,
            credentials.username,
            credentials.secret("password"),
        )
except ConnectionsError as refused:
    if refused.consent_missing:
        ...  # hold the run and tell the person
    raise
```

- **Sealed for the calling service.** The registry seals to the key the
  client made for this call and binds the service of the token, the person,
  the account and the client's nonce. A service that sends the token of
  another one opens nothing (`CONNECTIONS-SEALING`). No answer of the
  interface may be stored on the way (`Cache-Control: no-store`).
- **Bound to the person.** The registry, not the service, decides: the person
  owns the account (or is a member of its team), chose the service, and
  either works with the service right now (the person's own token) or left a
  running mandate. An account of someone else is refused like one that does
  not exist (`CONNECTIONS-NOT-ALLOWED`). Where only the consent is missing —
  the mandate ended or ran out — the registry answers
  `CONNECTIONS-CONSENT-MISSING`, so the service can hold its run and say so;
  `ConnectionsError.consent_missing` is true then.
- **Nothing to view.** Inside the block `credentials.secret(name)` gives a
  value; when the block ends the object holds none (`CONNECTIONS-CLOSED`).
  Printed it names the account only; it cannot be copied or serialised, so it
  does not end up in a log, a queue or the state of a run.
- **Recorded.** Every use and every refusal leaves a journal entry or an audit
  row with the correlation id the client passed (`correlation_id=`, the id of
  the run or turn); the person finds the uses under `GET /api/v1/me/uses`.
- **Checked input.** `person`, `account`, `public_key` and `client_nonce` are
  texts within their limits; anything else is refused with
  `CONNECTIONS-INVALID` before an account is read.

What a person sees and does when a service is refused (German):
[`docs/betrieb/nutzung-durch-dienste.md`](docs/betrieb/nutzung-durch-dienste.md).

## Minimum standard of the credential store

| Rule | How the registry keeps it |
|---|---|
| Declared | `storage.secrets` of the catalog entry: the database (sealed values, wrapped data keys) and the key volume (master keys, journal key) |
| Envelope encryption, key outside the database | one AES-256-GCM data key per account, wrapped by a key file of the key volume, a key service or a hardware module |
| Never readable | no route returns a credential; services get it only sealed to a key of their own for one call; the exit export holds none; a test calls every operation with every kind of caller |
| Every use recorded | journal entry and audit row in the transaction of the hand-over; a hand-over that cannot be recorded does not happen |
| Key change in one step | `python -m papaia_connections.main rotate-keys` |
| Removal of a person who left | `python -m papaia_connections.main remove-person SUBJECT` (dry run; `--confirm` removes) |

**Key change.** `rotate-keys` makes a new master key (key files), seals every
stored credential again with a new data key and a new nonce under the active
master key, and removes the key files nothing needs any more. Afterwards a
kept copy of an old master key, and an old data key, open nothing that is
stored. It prints counts and key ids only, writes the journal entries
`keys.rotated` and `keys.retired` and one audit row, and can run while the
service runs. With the key provider `openbao` or `pkcs11` the new key version
is made at the key service or in the token first and the old one is switched
off there afterwards. The steps for operators (German):
[`docs/betrieb/schluesseltausch.md`](docs/betrieb/schluesseltausch.md).

**Audit.** Every use of an account, every write and delete, every refused call
and every call of a service leaves one row in the format `papaia.audit/1`
(catalog id, operation, effect, subject, client, result, the registry's error
code, the id of the object) with the correlation id of the request
(`X-Papaia-Correlation-Id`; a missing or invalid one is replaced, the answer
carries it). A row never holds a value, a token or a text of the request. Rows
are written to the outbox tables of papaia-kit in the registry's database and
sent to the audit service over mutual TLS (`CONNECTIONS_AUDIT_*`); they leave
the outbox once acknowledged. Without the certificate they wait there;
`papaia_audit_outbox_depth{source="papaia-connections"}` under `/metrics`
shows how many. The token check names the client and, for a service, the
subject of each caller; a caller it cannot name is not signed in. A request
without a valid token is refused before any operation and leaves no row.

**Exit export.** `python -m papaia_connections.main export-exit --out FILE`
writes targets, accounts and mandates as one JSON document
(`papaia.connections-export/1`,
[`schemas/connections-export-1.json`](schemas/connections-export-1.json)) to a
new file only its owner can read. Credentials are not part of it.

The service runs as a core service of the platform. Development: `make lint
test`; against PostgreSQL and OpenBao `make test-live`, against SoftHSM2
`make test-hsm`, against an S3 server with object lock `make test-s3`. Each of
the three starts throw-away containers with credentials made for the run,
on free ports of 127.0.0.1, and removes them afterwards; `TEST_PREFIX` names
the containers. Against the running development compose
(`deploy/dev/compose.yaml`) `uv run pytest -m live` runs the same tests.

## Continuous integration

`.github/workflows/ci.yml` holds the mandatory checks; every job runs make
targets only:

| Job | Target | Checks |
|---|---|---|
| lint | `lint-style` | ruff, yamllint, shellcheck, hadolint |
| typecheck | `typecheck` | mypy `--strict` |
| test | `test` | unit tests |
| test-live | `test-live` | database, append-only journal, journal export and OpenBao against PostgreSQL and OpenBao in throw-away containers |
| test-hsm | `test-hsm` | key provider and journal marks against SoftHSM2 in a container |
| test-s3 | `test-s3` | journal export against an S3 server with object lock in a throw-away container |
| conformance | `check-static check-error-codes` | static suite of papaia-kit over `src/` (exceptions in `static-exceptions.toml`); every `CONNECTIONS-*` code of `src/` in the error list of the kit |
| licenses | `check-licenses` | licenses of the locked packages and of the images against the policy of papaia-kit (exceptions in `license-exceptions.toml`), `THIRD_PARTY_LICENSES.md` current |
| words | `check-words` | denied terms in every tracked and new file |
| pr-title | `check-pr-title` | Conventional Commits title (`PR_TITLE`) |
| secrets | `secrets` | secret scan over the full history |
| image | `image sbom` | image for `linux/amd64` and `linux/arm64` as OCI archive, CycloneDX SBOM per platform |
| vulnerabilities | `vulns image-packages` | complete Trivy report per platform; a CRITICAL or HIGH finding with a fix fails, one without a fix is listed in the artifact `scan-report` (`no-fix.txt`, 90 days) and the step summary (see [Image scan](SECURITY.md#image-scan)); the Debian packages of `deploy/fixed-packages.json` in at least their fixed version on every platform |
| scan-gate-selftest | `scan-gate-selftest` | the scan gate fails seeded fixable findings and passes seeded findings without a fix |
| publish (tags `v*` only) | `publish` | release check, build compared with the digest recorded in the tag, push, signature on the digest, SBOM attestation per platform (see [Release](#release)) |

Findings without a fix are reviewed once a month
([Monthly review](SECURITY.md#monthly-review)); a third-party image may get an
exception for a finding with a fix for at most 14 days, by digest and
countersigned, in `security/exceptions.yaml`.

Every job except publish runs on each push to `main` and `releases/*` and on
each pull request, and is a required check for merging into `releases/*`;
publish needs all of them. No test is skipped or marked as expected to fail:
the tests marked `live`, `hsm` and `s3` are left out of `make test` only
because the jobs test-live, test-hsm and test-s3 run them.

`make lint` additionally runs `check-manifest` (manifest suite of papaia-kit
over the catalog entry) and `check-catalog-consumer` (the kit's catalog reader
vectors against the reader the registry uses for the four-eyes setting); the
unit tests run the same suites.

The tools of these jobs run in containers pinned by tag and digest (see the
`*_IMAGE` variables of the Makefile). The image carries the labels
`org.opencontainers.image.*`, among them `org.opencontainers.image.papaia-kit`
with the version from `kit.lock`, and under
`/usr/share/licenses/papaia-connections/` its license, the third-party list and
the full license text of every package.

Without a hosted runner `make ci-local` runs the same jobs in the order of
the workflow and writes a protocol to `dist/ci-l/` (`papaia.ci-l/1`: commit,
image and SBOM digests, tool versions and images, result per job). The run is
`green` only when every job passed on a clean working tree.

papaia-kit is vendored under `vendor/papaia-kit/<version>/`; `kit.lock` names
its version, the commit and `SOURCE_DATE_EPOCH` of the kit's release build and
the SHA-256 of each file, and the tests compare the folder, `kit.lock` and
`uv.lock` with that release build record.

## Third-party components

[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) is generated with `make
notice` from the lock file and `licenses/images.json`. The Debian packages of
the base image, with the licenses their copyright files declare, are listed in
[licenses/base-image-packages.md](licenses/base-image-packages.md), generated
with `make base-image-packages` from the image of the Dockerfile's `FROM`
line; a test fails when the two name different images.

Security fixes of Debian packages that the pinned base digest does not carry
yet are taken from the Debian security archive in the final stage of the
Dockerfile, each package in its exact fixed version. They are recorded in
[deploy/fixed-packages.json](deploy/fixed-packages.json) with the findings they
close; `make image-packages` checks the built image of every platform against
that record. A step is removed once the digest of the base tag carries the fix.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) for the pull request workflow and
[SECURITY.md](SECURITY.md) for reporting a vulnerability. Changes are listed in
[CHANGELOG.md](CHANGELOG.md).

## License

MIT, see [LICENSE](LICENSE). Name and logo: [TRADEMARK.md](TRADEMARK.md).
