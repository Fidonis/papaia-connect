# papaia Connect

Connection registry of the papaia platform: a person, a team or the
company adds an account for a mail server, a calendar, a database or another
target once, and every service of the platform may use it within the same
rights.

- **Approved targets.** An administrator sets up a target (protocol, host,
  port, highest data class, groups that may use it). Whether a second person
  approves it is the platform's four-eyes setting (see
  [Four-eyes rule](#four-eyes-rule)).
- **Accounts.** A person adds an own account on an approved target without
  further approval. Team and company accounts belong to a group. A company
  account can also belong to a service account of the platform, for example
  the sources of a document ingester (see
  [Accounts of a service](#accounts-of-a-service)).
- **Protocols.** `imap`, `caldav`, `carddav`, `smtp`, `sql`, `rest`, `mcp`
  and, for document sources, `webdav` (with the server kind `nextcloud`,
  `owncloud` or `sharepoint`), `smb`, `s3` and `sftp`.
- **Credentials** are write-only. At rest every account has its own AES-256-GCM
  data key, bound to account and target and wrapped by a key provider: key
  files (RFC 5649 key wrap), the Transit engine of OpenBao, or a hardware
  security module over PKCS#11. A service gets them only sealed with hybrid post-quantum HPKE
  (ML-KEM-1024 with P-384, HKDF-SHA384, AES-256-GCM) to a key valid for one
  call, together with the destination, its nonce and a 60 s expiry.
- **Limits.** Bodies up to 16 KiB, at most 8 secret fields of 4 KiB each;
  each service has its own rate on the use endpoints (429 beyond it).
- **TLS 1.3 only** on the own port, mutual TLS with `CONNECT_TLS_CLIENT_CA`.
  Hybrid post-quantum key exchange needs OpenSSL 3.5 or later in the image.
- **Journal.** Hash chain with the time of each entry and an HMAC-SHA384 under
  a key outside the database; triggers refuse UPDATE, DELETE and TRUNCATE;
  the service role may only read and append (see [Installation](#installation)). `python -m
  papaia_connect.main verify-journal` checks chain and marks.
  Each entry names who acted: a person by the subject of her token, or a
  service by its service account from the naming register of papaia-kit
  (`svc-<module>-<purpose>` or a registered existing name such as
  `flow-control`). A use with the person's own token names the person; a use
  with the service's own token names the service account of the client the
  token was issued to, and a hold of the brake the account whose call
  tripped it. The audit row carries the same account as `service_account`.
  Every client in `CONNECT_SERVICE_CLIENTS` must be a registered service
  account of its service's module, or of an installed add-on of the
  service's name ([installed add-ons](#accounts-of-installed-add-ons)), and
  every gate in `CONNECT_DELEGATE_CLIENTS` a registered client with token
  exchange, otherwise the registry does not start; a token of any other
  client is refused (401). No field of a request names an account.
- **The person's own token.** A service's gate exchanges the person's
  standing grant for a token meant only for the registry
  (`CONNECT_DELEGATE_CLIENTS`); the person then comes from the token, not
  from the request. Without it a service needs a mandate: choosing a service
  creates one, it ends after `CONNECT_MANDATE_DAYS` unless the person is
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
- **Write-once copy of the journal.** `python -m papaia_connect.main
  export-journal` copies the entries after the last copied one as a batch
  (one JSON object per line) to an S3-compatible bucket with object lock
  (retention COMPLIANCE, `CONNECT_WORM_RETENTION_DAYS`, default 180, see
  [Journal retention and personal data](#journal-retention-and-personal-data)) and
  to a directory (`CONNECT_WORM_DIR`, files read-only, never replaced).
  A batch is named after its first and last sequence number and the digest
  of its last entry. Only a journal whose chain and marks hold is copied; a
  bucket without object lock, or one that drops the retention, is refused.
  The position per target is kept in the database and only moves forward.
  `verify-export` reads every batch back and checks names, gap-free chain,
  marks and that the database still holds the same entries.
  `export-journal --every 300` (or `CONNECT_WORM_EVERY_S`) keeps the
  export running: a run now and then every interval (varied by up to 10 %),
  one exporter at a time across all replicas (advisory lock), a failed run is
  logged (`journal export failed target=… reason=…`) and retried in the next
  one. `CONNECT_WORM_MAX_FAILURES` failed runs in a row end the process
  with exit 1, so the service manager restarts it and the alert sees it.
  SIGTERM ends it after the current run.
  Without any `CONNECT_WORM_*` storage the interval copy is switched
  off: it says so and ends with exit 0. Under `kritis` the copy is required
  and the same case ends with exit 1.
- **Brake and transparency.** A service asking for credentials of more distinct
  persons within an hour than `CONNECT_USE_PERSONS_PER_HOUR` (500) is held
  until an administrator releases it; every person can list when which service
  used their accounts (`GET /api/v1/me/uses`).
- **Profile `kritis`** (`CONNECT_PROFILE=kritis`) for critical
  infrastructure: four eyes always, no target without TLS, a key service
  instead of key files, no automatically created keys, mutual TLS required.
- **Use per service.** The owner decides which services of the platform may
  use an account; by default all of them. Every hand-over is recorded without
  its value.

- **Hardware security module** (`CONNECT_KEY_PROVIDER=pkcs11`, extra
  `hsm`): an AES-256 master key generated in the token, never extractable,
  wraps the data keys with RFC 5649 key wrap when the token shows on a
  throw-away key that its mechanism produces exactly that, else with AES-GCM
  bound to the account. The journal marks are HMAC-SHA384 in the token; a
  token without that mechanism is refused. Settings `CONNECT_PKCS11_*`
  in `.env.example`; `make test-hsm` runs the tests against SoftHSM2 in a
  container.
- **Key ceremony for the token.** `python -m papaia_connect.main
  init-pkcs11-keys` generates the master key and the journal key in the
  token named by `CONNECT_PKCS11_*` (sensitive, never extractable, token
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

Within papaia, the core's optional profile `connect` (setup option
`--connect`) runs the registry, its init container and its database with
the settings below, the certificates of the platform PKI and the backup of
database and key volume together; see the core's README. This section
describes a stand-alone installation with Docker Compose.

The registry uses two database logins and an init container:

- **The owner of the schema** (`CONNECT_MIGRATE_DB_URL`) is used only by
  the one-shot init container `connect-migrate`
  (`python -m papaia_connect.main migrate`). It applies the migrations
  and makes the service's login a member of `connect_app`, then ends.
- **The service's own login** (`CONNECT_DB_URL`) gets data rights only:
  the journal for reading and appending, and one function that sets the
  database's four-eyes setting. It cannot create, alter or drop a table, nor
  switch off a trigger. Create it once as the database administrator, with no
  further attributes: `CREATE ROLE connect_service LOGIN PASSWORD '…';`.
  It must not hold `CREATE` on the schema `public` (the default from
  PostgreSQL 15 on).

The running service never sees the owner's login. It refuses to start when
`CONNECT_MIGRATE_DB_URL` is set in its environment, when its login could
change the schema (owner, superuser, `CREATEROLE` or `CREATE` on the schema),
or when a migration is missing; `migrate` refuses equal logins. For
development only, `CONNECT_DEV_OWNER_LOGIN=true` lets one login do both,
with a warning at every start; the profile `kritis` refuses the flag. The
messages name the setting, never a URL or a password.

**1. Pick the image by digest** and check its signature first (see
[Verifying the image](#verifying-the-image)). `CONNECT_IMAGE` names version
and digest, never a tag alone:
`ghcr.io/fidonis/papaia-connect:0.3.0@sha256:<digest of the release>`.

**2. Passwords** of the two logins go into two files in a directory only the
operator can enter; the files stay readable for the database user inside the
container:

```sh
mkdir -p secrets && chmod 700 secrets
openssl rand -hex 32 > secrets/connect-owner-db-password
openssl rand -hex 32 > secrets/connect-service-db-password
chmod 644 secrets/*
```

`.env` (mode 0600) carries the same two values as
`CONNECT_OWNER_DB_PASSWORD` (for the init container) and
`CONNECT_SERVICE_DB_PASSWORD` (for the service), and `CONNECT_IMAGE`.

**3. The service login** is created once, on the empty database, by
`initdb/10-service-login.sh` (mode 0755); psql reads the password from the
secret file itself, so it is in no variable and no argument:

```sh
#!/usr/bin/env bash
set -euo pipefail
psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER}" --dbname "${POSTGRES_DB}" <<'SQL'
\set pw `cat /run/secrets/connect-service-db-password`
CREATE ROLE connect_service LOGIN PASSWORD :'pw';
SQL
```

**4. Compose file.** Each login reaches only the container that uses it:

```yaml
services:
  connect-db:
    image: postgres:18.3
    environment:
      POSTGRES_DB: connect
      POSTGRES_USER: connect_owner
      POSTGRES_PASSWORD_FILE: /run/secrets/connect-owner-db-password
    secrets:
      - connect-owner-db-password
      - connect-service-db-password
    volumes:
      - connect-db:/var/lib/postgresql
      - ./initdb:/docker-entrypoint-initdb.d:ro
    healthcheck:
      test: ["CMD", "pg_isready", "-U", "connect_owner", "-d", "connect"]
  connect-migrate:
    image: ${CONNECT_IMAGE}
    command: ["migrate"]
    restart: "no"
    environment:
      CONNECT_MIGRATE_DB_URL: postgresql://connect_owner:${CONNECT_OWNER_DB_PASSWORD}@connect-db:5432/connect
      CONNECT_DB_URL: postgresql://connect_service@connect-db:5432/connect
    read_only: true
    security_opt: [no-new-privileges:true]
    cap_drop: [ALL]
    depends_on:
      connect-db:
        condition: service_healthy
  connect:
    image: ${CONNECT_IMAGE}
    restart: unless-stopped
    environment:
      CONNECT_DB_URL: postgresql://connect_service:${CONNECT_SERVICE_DB_PASSWORD}@connect-db:5432/connect
      CONNECT_OIDC_ISSUER: ${CONNECT_OIDC_ISSUER}
      CONNECT_PLATFORM_CATALOG: /etc/papaia/platform/services.json
    volumes:
      - connect-keys:/var/lib/connect/keys
      - ./platform/services.json:/etc/papaia/platform/services.json:ro
    read_only: true
    tmpfs:
      - /tmp:size=16m,mode=1777,noexec,nosuid,nodev
    security_opt: [no-new-privileges:true]
    cap_drop: [ALL]
    depends_on:
      connect-migrate:
        condition: service_completed_successfully
secrets:
  connect-owner-db-password:
    file: ./secrets/connect-owner-db-password
  connect-service-db-password:
    file: ./secrets/connect-service-db-password
volumes:
  connect-db:
  connect-keys:
```

The image runs as user 10001 without root, with a read-only file system, no
capabilities and `no-new-privileges`. The init container reads only the
login name of `CONNECT_DB_URL`, so it needs no password of the service.
The remaining settings (clients, TLS, key provider, audit delivery, journal
copy) are in [`.env.example`](.env.example); TLS with client certificates is
required in the profile `kritis`. The steps for operators (German):
[`docs/betrieb/datenbank-anmeldungen.md`](docs/betrieb/datenbank-anmeldungen.md).

## Upgrade

1. Read the CHANGELOG of every version in between and take a backup (see
   [Backup and restore](#backup-and-restore)).
2. Check the signature of the new image and set `CONNECT_IMAGE` to its
   version and digest.
3. `docker compose up -d`. The init container runs first and applies the new
   migrations as the owner of the schema; the service waits for it and does
   not start on a schema with a missing or changed migration.
4. Check: `docker compose logs connect-migrate` names the applied
   migrations, and `docker compose run --rm --no-deps connect
   verify-journal` reports an intact journal.

**Rollback.** Migrations only move forward, and an older image does not
notice a newer schema. To go back, stop the registry, restore the backup taken
in step 1 (database and key volume) and set `CONNECT_IMAGE` to the
previous digest. Uses and changes after the backup are lost from the registry;
their audit rows stay with the audit service.

## Backup and restore

The database holds the sealed credentials and the wrapped data keys; the key
volume `connect-keys` holds the master keys and the journal key. Neither
is of use without the other, so both are always saved and restored together,
from the same moment. With the key provider `openbao` or `pkcs11` the master
key stays in the key service or the token: back it up there by its own
procedure and keep the volume with the database all the same.

**Backup.** Stop the registry, so no write and no key change falls between the
two copies, and start it again afterwards:

```sh
docker compose stop connect
docker compose exec -T connect-db \
  pg_dump --username connect_owner --dbname connect --format custom \
  > connect-db.dump
docker compose run --rm --no-deps -T --entrypoint tar connect \
  -C /var/lib/connect/keys -cf - . > connect-keys.tar
docker compose start connect
```

Both files hold secrets: keep them encrypted and apart from the database
password files. Do not run `rotate-keys` between a backup and its restore
check; it removes master key files that the older dump still needs.

**Restore** into an installation with new, empty volumes and the same
password files:

```sh
docker compose up -d connect-db
docker compose run --rm connect-migrate
docker compose exec -T connect-db \
  pg_restore --username connect_owner --dbname connect \
  --clean --if-exists --single-transaction < connect-db.dump
docker compose run --rm --no-deps -T --entrypoint tar connect \
  -C /var/lib/connect/keys -xf - < connect-keys.tar
docker compose run --rm --no-deps connect verify-journal
docker compose up -d connect
```

The init container creates the roles of the schema before the dump replaces
its objects. `verify-journal` checks chain and marks with the restored journal
key; afterwards let a service use one account once, which opens a credential
with the restored master key.

The same steps for operators (German):
[`docs/betrieb/sicherung-und-aktualisierung.md`](docs/betrieb/sicherung-und-aktualisierung.md).

## Verifying the image

Images are published only for a tag `vX.Y.Z`, as
`ghcr.io/fidonis/papaia-connect:X.Y.Z`, and signed with cosign on their
digest. The public key `cosign.pub` is attached to every release of this
repository. Check an image by digest before you run it:

```sh
cosign verify --key cosign.pub \
  ghcr.io/fidonis/papaia-connect@sha256:<index digest>
cosign verify-attestation --key cosign.pub --type cyclonedx \
  ghcr.io/fidonis/papaia-connect@sha256:<platform manifest digest>
```

The first command checks the signature of the multi-platform index; the
second the CycloneDX SBOM attached to the manifest of one platform (`docker
buildx imagetools inspect` lists the manifests). Inside the image,
`/usr/share/licenses/papaia-connect/` holds the license, the third-party
list, the package list of the base image and the license texts.

## Release

The steps for whoever cuts a release; the tag itself is pushed by hand.

1. The version in `pyproject.toml` and the `ARG VERSION` default of the
   Dockerfile name the release, the CHANGELOG has a dated section for it, and
   every decision record and exception is accepted and countersigned.
   `uv run --locked python ci/release.py check --tag vX.Y.Z` checks all of
   this.
2. Build the release commit in a fresh clone with the BuildKit of the CI:
   `make release-builder`, then `BUILDX_BUILDER=papaia-connect-release make
   image VERSION=X.Y.Z`, and read the index digest: `jq -r
   '."containerimage.digest"' dist/image-metadata.json`. Builds are
   reproducible (base images and BuildKit by digest, locked packages,
   timestamps of the commit), so a second build, on another machine as well,
   gives the same digest. A fresh clone matters: the build sets file times
   newer than the commit to the commit time but keeps older ones.
3. Record it in the annotated tag and push the tag:
   `git tag -a vX.Y.Z -m "papaia-connect X.Y.Z" -m "Image-Digest: sha256:<hex>"`.
4. The job publish runs after every other job passed: it repeats the check of
   step 1, builds the image without pushing and stops when the digest differs
   from the recorded one. Only then it pushes the same build, compares the
   pushed digest once more, signs it and attaches the SBOM of each platform.
   `dist/published.txt` names image, version and digest.
5. Pin the published digest in the core and attach `cosign.pub` to the
   release.

A release is gated by the joint test of the platform core, papaia Me and
papaia Connect on their release candidates. Release 0.2.0 is an exception: it
was published without that run, which is still outstanding.
[Traceability](docs/traceability.md) covers release 0.1.0; it lists the
requirements the registry answers for with the test that proves each and cites
the passing joint run (run id, date, result, the sha256 of its
report and the candidate commits); `make check-traceability` checks it.

## Four-eyes rule

Whether a second person approves a new target is one setting of the platform,
`approvals.four_eyes` (`on`/`off`, default `off`), which the core publishes in
its catalog `platform/services.json`. The registry reads the catalog with the
kit's reader (`CONNECT_PLATFORM_CATALOG`, default
`/etc/papaia/platform/services.json`, mounted read-only) and keeps no setting
of its own; a change takes effect within 60 s.

- **`off`:** the proposing administrator's own approval suffices. Its audit
  row (`propose_target` or `approve_target`) carries
  `"selbstfreigabe": true` in `detail`.
- **`on`:** a second person approves: another administrator or a holder of
  the platform role `papaia-confirm`, who then also sees the waiting targets.
  The proposer's own approval is refused with `CONNECT-FOUR-EYES` (409).
- **Profile `kritis`, or no valid catalog:** four eyes are on, whatever the
  catalog says.
- **Database.** The setting `settings.four_eyes` follows the catalog at the
  start and every 15 s. The service's own login writes it through one
  function of the owner (`set_four_eyes(boolean)`, `SECURITY DEFINER`, fixed
  `search_path`), the only right it has on that table; each change leaves a
  `config_changed` row. A trigger refuses an approval by the proposer while
  it is on, also for a direct write to the table.

## Catalog entry

The registry is the catalog entry `connect` of the platform (kind `rest`,
audience `papaia-connect`, contract generation 9):
[`deploy/catalog/exposes.yaml`](deploy/catalog/exposes.yaml). The core keeps
the file as the `exposes.yaml` of its profile `connect`. Each route is one
operation of the entry; a test compares both, and `make check-manifest` runs
the manifest suite of papaia-kit over the file. The entry also declares the
role `connect-admin`, the two volumes, where secrets are kept
(`storage.secrets`), the stored personal data and the exit export. The sealed
hand-over (`hand-over/v3`) stays a contract of its own: `use_account` returns
the sealed form, and services open it with the client of this package
(`papaia_connect.client`), never with code of their own.

A request body holds the fields of its operation only; an unknown field is
refused with `CONNECT-INVALID`.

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

**Write-once copy.** `CONNECT_WORM_RETENTION_DAYS` (default 180) is the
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
`python -m papaia_connect.main remove-person SUBJECT`, run with the
owner's login (`CONNECT_MIGRATE_DB_URL`) like `migrate`, after the person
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
`papaia-connect/remove-person`) commit together. Afterwards a service
asking for that person is refused with `CONNECT-FORBIDDEN` and nothing is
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
  "code": "CONNECT-CONSENT-MISSING",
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
- The status follows the class: `CONNECT-FOUR-EYES` and
  `CONNECT-TARGET-NOT-APPROVED` answer 403, `CONNECT-TOO-LARGE` 422,
  `CONNECT-SERVICE-HELD` 429 (`budget_exceeded`, not retryable),
  `CONNECT-RATE` 429 with `Retry-After`, failures of the key provider, TLS
  and journal 503, an unexpected failure 500 (`CONNECT-ERROR`).

`make check-error-codes` (part of `make lint` and of the conformance job)
fails when the server code holds a `CONNECT-*` code that is not in the
error list of the kit.

## Use by a service, without viewing

A service of the platform uses an account through the client of this package
and never sees more of it than one connection needs:

```python
from papaia_connect.client import ConnectClient, ConnectError

client = ConnectClient(http, token, service="flow")
try:
    async with client.use(person, account_id, correlation_id=run_id) as credentials:
        await connect(
            credentials.account.host,
            credentials.account.port,
            credentials.username,
            credentials.secret("password"),
        )
except ConnectError as refused:
    if refused.consent_missing:
        ...  # hold the run and tell the person
    raise
```

- **Sealed for the calling service.** The registry seals to the key the
  client made for this call and binds the service of the token, the person,
  the account and the client's nonce. A service that sends the token of
  another one opens nothing (`CONNECT-SEALING`). No answer of the
  interface may be stored on the way (`Cache-Control: no-store`).
- **Bound to the person.** The registry, not the service, decides: the person
  owns the account (or is a member of its team), chose the service, and
  either works with the service right now (the person's own token) or left a
  running mandate. An account of someone else is refused like one that does
  not exist (`CONNECT-NOT-ALLOWED`). Where only the consent is missing —
  the mandate ended or ran out — the registry answers
  `CONNECT-CONSENT-MISSING`, so the service can hold its run and say so;
  `ConnectError.consent_missing` is true then.
- **Nothing to view.** Inside the block `credentials.secret(name)` gives a
  value; when the block ends the object holds none (`CONNECT-CLOSED`).
  Printed it names the account only; it cannot be copied or serialised, so it
  does not end up in a log, a queue or the state of a run.
- **Recorded.** Every use and every refusal leaves a journal entry or an audit
  row with the correlation id the client passed (`correlation_id=`, the id of
  the run or turn); the person finds the uses under `GET /api/v1/me/uses`.
- **Checked input.** `person`, `account`, `public_key` and `client_nonce` are
  texts within their limits; anything else is refused with
  `CONNECT-INVALID` before an account is read. For an account of the target m365 a `client_nonce` is used once: the
  registry keeps a digest of it for a day, and a second use is refused with
  `CONNECT-INVALID`, so a request that was recorded cannot make it sign again; a request the quota refused takes no nonce and may be sent again.

What a person sees and does when a service is refused (German):
[`docs/betrieb/nutzung-durch-dienste.md`](docs/betrieb/nutzung-durch-dienste.md).

## Accounts of a service

A company account can belong to a service account of the platform instead of
a person or a team, for example a source a document ingester reads on its own
schedule. Only that service account gets its credentials, with its own token;
no person, no gate acting as a person and no other service does. Decision
record: [ADR 0003](docs/adr/0003-accounts-owned-by-a-service.md).

**Who may own accounts.** A service account that `CONNECT_SERVICE_CLIENTS`
maps to its service and that a register lists for it: the naming register of
papaia-kit for that service's module (`svc-<module>-<purpose>`), or the
installation register for an add-on of the service's name. The account's owner
is `service:<service account>`.

**Required setting.** A service that only reads its own accounts, such as an
ingester, also goes into `CONNECT_PERSON_TOKEN_SERVICES`. Being a service
client, its service is one persons may choose for their accounts (by default
all services of the platform are chosen); listed there and without a gate it
never gets a person's account, as it has neither her token nor a mandate that
counts.

**Administrators** (role `connect-admin`) manage them; no route returns a
credential:

| Route | Operation | Body / answer |
|---|---|---|
| `GET /api/v1/service-owned/accounts` | `list_service_owned_accounts` | `{"accounts": [...], "service_accounts": [...]}`: the accounts with owner and target, and the service accounts that may own accounts |
| `POST /api/v1/service-owned/accounts` | `add_service_owned_account` | `service_account`, `target` (approved), `label`, `username`, `secret`, optional `path`; 201 with the account |
| `DELETE /api/v1/service-owned/accounts/{id}` | `delete_service_owned_account` | 204 |

**The owning service** reads them with the token of its service account:

| Route | Operation | Body / answer |
|---|---|---|
| `POST /api/v1/use/own/accounts` | `list_own_accounts` | `{}` or `{"protocol": "webdav"}`; `{"accounts": [...]}` on approved targets |
| `POST /api/v1/use/own` | `use_own_account` | `account`, `public_key`, `client_nonce`; the sealed hand-over as for `use_account` |

An account as listed:

```json
{
  "id": "4f0c…",
  "label": "Documents",
  "username": "ingest",
  "path": "/remote.php/dav/files/ingest/Documents",
  "owner": "service:svc-rag-ingest",
  "services": ["rag"],
  "target": {"id": "9a1e…", "protocol": "webdav", "kind": "nextcloud",
             "host": "cloud.example.test", "port": 443, "tls": true,
             "max_class": "confidential", "state": "approved"}
}
```

The client of this package opens the hand-over; the sealed claims name
`service:<service account>` in place of a person, so the client opens them
only when it is made for that service account:

```python
client = ConnectClient(http, token, service="rag", service_account="svc-rag-ingest")
async with client.use_own(account_id, correlation_id=run_id) as credentials:
    await sync(
        credentials.account.host,
        credentials.account.path,
        credentials.username,
        credentials.secret("password"),
    )
```

- **Refusals.** An account of another service account, of the same service
  or another one, looks like a missing one (`CONNECT-NOT-ALLOWED`); a
  person's token or a gate is refused (`CONNECT-FORBIDDEN`); a withdrawn
  target gives `CONNECT-TARGET-NOT-APPROVED`, a held service
  `CONNECT-SERVICE-HELD`.
- **Recorded.** Every hand-over writes the journal entry `account.used`
  (actor: the service account, `owner`, `by: owner`) and the audit row
  `use_own_account` with the correlation id; every refusal its audit row.
  Adding and deleting are journalled and audited like any account.
- **No mandate and no brake per person**: no person is involved. A held
  service gets nothing all the same, and the rate per service applies.
- **Credential fields.** `password`, `token`, `client_secret`, `api_key`,
  `private_key` and `passphrase` (SFTP with a key), `secret_access_key` (S3;
  the access key id is the user name). `path` names the collection, share,
  bucket or directory. `tls` means the encrypted channel of the protocol:
  HTTPS for WebDAV and S3, SMB 3 encryption, SSH for SFTP.
- **Rotation.** `rotate-keys` re-encrypts these accounts like every other. A
  new credential is a new account: add it, point the service at its id,
  delete the old one.

The steps for operators (German):
[`docs/betrieb/konten-fuer-dienste.md`](docs/betrieb/konten-fuer-dienste.md).

### Accounts of installed add-ons

An add-on installed from a catalog brings its own names, which the kit's
register does not know. The platform core records them in the installation
register `names-installation.json` (format `papaia.names-installation/1`) and
mounts its folder read-only at `/etc/papaia/names`. The registry reads it once,
at start:

- **The file** is a regular file, no link, not writable by group or others, and
  owned by root or by the account the core writes its files with (the owner of
  the mounted folder or of the platform catalog). An installation without the
  file has no add-on names.
- **The names** are checked by the loader of papaia-kit: roles, service
  accounts and audiences only (no token exchange), each in the namespace of its
  add-on, never a name or module of the platform. A file that fails any of
  this is refused as a whole, and the registry does not start.
- **Who is who.** A service account listed for the add-on `acme` may be mapped
  to the service `acme` only (`CONNECT_SERVICE_CLIENTS=svc-acme-sync=acme`),
  never to a service of the platform and never to another add-on (the add-on
  `m365-connect` brings `svc-m365-connect-graph` for the service `m365-connect`
  and `mcp-m365-connect` as its audience). Gates stay clients of the platform.
- **Choice.** An add-on's service is a service persons may choose for their
  accounts, but it is never chosen for them: an account added without a list of
  services gets the services of the platform only, so an add-on has a mandate
  only where a person named it. An add-on that only reads its own accounts goes
  into `CONNECT_PERSON_TOKEN_SERVICES`, like every such service.
- **Own accounts** stay with the service they were added for. A service account
  that later passes to another add-on does not take the stored credentials
  along.
- **Changes** to the register take effect with the next start of the registry.

## Removal of a service

When a service is uninstalled for good, the operator removes what the registry
holds for it, so that a service of the same name installed later starts without
it. Run it with the owner's login like `remove-person`, after the service left
`CONNECT_SERVICE_CLIENTS` and `CONNECT_DELEGATE_CLIENTS` and the registry
restarted (a confirmed run is refused while either still maps it):

```sh
python -m papaia_connect.main remove-service SERVICE
python -m papaia_connect.main remove-service SERVICE --confirm --operator NAME --reason TEXT
```

`SERVICE` is the name in `CONNECT_SERVICE_CLIENTS` (`flow`), not the module
(`papaia-flow`). Without `--confirm` it is a dry run that prints counts and
account ids, never a credential, label or user name. It removes:

- the accounts of its service accounts, with their credentials (encrypted
  record and wrapped data key);
- the service from the accounts of persons and teams; the accounts stay;
- its mandates, ended ones included, and a hold on it.

Other services, persons, targets, keys and the journal are not touched. The
removal, one journal entry `service-removed` (service, counts, removed account
ids, operator, reason) and one audit row (`config_changed`, writer
`papaia-connect/remove-service`) commit together. A second run finds nothing
and exits 0. While connections of persons to Microsoft 365 hang on the service,
a confirmed run is refused and changes nothing; end the connections first with
`end-connections SERVICE` (dry run unless `--confirm --operator NAME --reason TEXT`;
it works whatever the switch for connections says). The steps for operators (German):
[`docs/betrieb/dienste-entfernen.md`](docs/betrieb/dienste-entfernen.md).

## Signing keys of the target `m365`

Preparation for the target `m365` (ADR 0004): RSA keys that sign the client
assertions of an application live in OpenBao Transit or in a PKCS#11 token and
never leave it. The provider `file` cannot hold them and is refused, as is the
creation of an application while it is the provider; the
profile `kritis` takes `pkcs11` only. The service signs with a token of its own
(`CONNECT_M365_SIGN_TOKEN_FILE`) that may sign and read the public key; keys are
made, switched and retired by the operator's command
`python -m papaia_connect.main m365-key` (a dry run unless `--confirm
--operator NAME --reason TEXT`; one journal entry per step), with credentials
the service never holds. The policies are `deploy/openbao/connect-m365-*.hcl`;
see [`docs/betrieb/signaturschluessel.md`](docs/betrieb/signaturschluessel.md).
Migration 0016 holds the key versions (state and public certificate, no key
material). The target, the accounts and the hand-over come with the target
itself.

## Minimum standard of the credential store

| Rule | How the registry keeps it |
|---|---|
| Declared | `storage.secrets` of the catalog entry: the database (sealed values, wrapped data keys) and the key volume (master keys, journal key) |
| Envelope encryption, key outside the database | one AES-256-GCM data key per account, wrapped by a key file of the key volume, a key service or a hardware module |
| Never readable | no route returns a credential; services get it only sealed to a key of their own for one call; the exit export holds none; a test calls every operation with every kind of caller |
| Every use recorded | journal entry and audit row in the transaction of the hand-over; a hand-over that cannot be recorded does not happen |
| Key change in one step | `python -m papaia_connect.main rotate-keys` |
| Removal of a person who left | `python -m papaia_connect.main remove-person SUBJECT` (dry run; `--confirm` removes) |
| Removal of an uninstalled service | `python -m papaia_connect.main remove-service SERVICE` (dry run; `--confirm` removes) |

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
sent to the audit service over mutual TLS (`CONNECT_AUDIT_*`); they leave
the outbox once acknowledged. Without the certificate they wait there;
`papaia_audit_outbox_depth{source="papaia-connect"}` under `/metrics`
shows how many. The token check names the client and, for a service, the
subject of each caller; a caller it cannot name is not signed in. A request
without a valid token is refused before any operation and leaves no row.

**Exit export.** `python -m papaia_connect.main export-exit --out FILE`
writes targets, accounts and mandates as one JSON document
(`papaia.connect-export/1`,
[`schemas/connect-export-1.json`](schemas/connect-export-1.json)) to a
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
| conformance | `check-static check-error-codes` | static suite of papaia-kit over `src/` (exceptions in `static-exceptions.toml`); every `CONNECT-*` code of `src/` in the error list of the kit |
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
`/usr/share/licenses/papaia-connect/` its license, the third-party list and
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
