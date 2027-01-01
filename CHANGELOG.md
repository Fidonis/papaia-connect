# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Release notes are generated automatically by [release-drafter](https://github.com/release-drafter/release-drafter)
based on merged pull requests; this file mirrors the published releases.

## [Unreleased]

### Changed

- The add-on of the target m365 is named `m365-connect`, as an add-on installed from a catalog brings its names: the service is `m365-connect`, its service account `svc-m365-connect-graph` and the subject of the certificates `m365-connect-<application>`. The service account is read from the installation register of the core and needs no entry in the register of the kit. The service account of the add-on may hold its service (`CONNECT_HOLD_CALLERS=admin,service:svc-m365-connect-graph=m365-connect`); only a person with `connect-admin` releases it.

- The signatures made for persons are counted apart from those of the teams, with a quota of
  their own (shown under `person:<id>`; a person past it gets `CONNECT-RATE`, no person can
  hold the service of the teams), the start and the redemption of a connection have a
  rate per person, and `CONNECT_M365_PERSON_EXCHANGES_PER_HOUR` defaults to 60. A value of
  `0` still means no limit, only when set on purpose, and is logged as a warning.

- Refused signatures of persons are counted by the limit that caused them (`connect_m365_person_signatures_refused_total{reason}`: person or application, minute or hour; no person named), leave at most one log line a minute for each reason, and the example rules gain `ConnectM365PersonApplicationQuotaReached`.

- The registry takes each client `client_nonce` of a hand-over for an account of the target m365 once (`CONNECT-INVALID` for a second use, in every replica, for a day): a repeated request would cost quota and another signature. Other targets are unchanged and the catalog keeps `retry: safe`; the `client_nonce` field of `use_own_account` in the catalog states the rule for m365. The migration `0026` adds the table of the nonces.

### Fixed

- The registry no longer fails to start once an application of the target m365 exists on the default key provider `file`: creating an application is refused with `CONNECT-KEYS` while the provider cannot hold signing keys (`file`, or `openbao` under the profile `kritis`), and a start with such an application already in the database runs, reports the signing as not configured and refuses every hand-over for m365, instead of exiting. The manager's credentials in the service environment and a missing token still stop the start, and nothing signs with a file key.

- A hand-over for an account of the target m365 that the quota refuses (`CONNECT-RATE`, `CONNECT-SERVICE-HELD`) no longer leaves a client nonce behind and may be sent again with the same nonce; the nonce is taken once after the quota, before anything is signed, and two equal requests at once still give one signature. A request with a used nonce now counts as an attempt before it is refused.
- Counting the attempts to sign no longer takes one lock for the whole service and no longer cleans up on every attempt: an attempt locks only its application and its caller, the counts use the existing indexes, and the periodic run removes old attempts in bounded steps. The migration `0027` adds an index on the time of the attempts (short write lock on a small table; see the update notes).
- The platform halt is checked again after the signature of an assertion, so a halt that
  arrives while the key service signs stops the hand-over.
- A token of the identity provider that is not an access token (`typ` other than
  `Bearer`) is refused.
- The display text of a Microsoft account leaves out direction and invisible characters.
- `CONNECT_HOLD_CALLERS` names a service account only for the service it belongs to; any other entry stops the start.
- `remove-service` is refused while connections of persons to Microsoft 365 hang on the service, so no refresh token stays behind; the dry run counts them.
- A connection of a person is started or completed only while the service `m365-connect` is configured, and `remove-service` and a connection being made exclude each other, so no connection is left without its service.
- A registry that was not restarted after `remove-service` makes no further connection of a person to the removed service: the removal in the journal stops every start and completion in a registry started before it, also one under way. A renewal of a connection needs the configured service like the start and the completion do, and the start of the registry warns when connections of persons are on and the service `m365-connect` is not configured.
- An attempt of a person on the connection of another person (exchange, confirm, end, delete, change of services, end of a mandate, use) is journalled as `m365.grant.foreign`, with who tried (the person, or the service account that named the person), the connection and the kind of attempt.
- A connection of a person ends only into the state `reconnect` or `locked`; the store refuses any other state as an additional safeguard. The migration `0025` adds an index for the lookup of the removal of a service.
- The operator command `end-connections SERVICE` ends every connection of persons that hangs on a service (token, account and grant; one journal entry and one audit row each), as a dry run unless confirmed, whatever the switch for connections says.

## [0.3.0] - 2026-12-29

An add-on installed from a catalog owns accounts like a service of the
platform, and the operator removes what the registry holds for a service that
was uninstalled. Built with papaia-kit 0.6.0. No migration and no new setting.

### Added

- **Service accounts of installed add-ons** (#28): the registry reads the
  installation register of the platform core, mounted read-only at
  `/etc/papaia/names`, and accepts the service accounts it lists for the
  service of the add-on's name, so an add-on owns accounts and fetches them
  like a service of the platform. An add-on's service is never chosen for a
  person's account; the person names it. A register that is not accepted stops
  the start.
- **Removal of an uninstalled service** (`remove-service SERVICE`): the
  accounts of its service accounts with their credentials, its bindings on the
  accounts of persons and teams, its mandates and a hold on it, with one
  journal entry and one audit row. Dry run unless confirmed.

### Changed

- An account of a service account is handed over only while it names the calling
  service. A service account that passes to another add-on does not take the
  stored credentials along.
- The registry builds and checks with papaia-kit 0.6.0.

### Known limitations

- The known limitations of 0.1.0 still apply.

## [0.2.0] - 2026-12-23

The registry takes the sources of a document ingester: further protocols and
accounts owned by a service account. Built with papaia-kit 0.5.0, whose naming
register knows the service account `svc-rag-ingest` of the RAG ingester, so the
platform core moves the kit and this image together.

### Added

- **Protocols for document sources** (#26): targets take `webdav` (with the
  server kind `nextcloud`, `owncloud` or `sharepoint`), `smb`, `s3` and `sftp`;
  accounts take the fields `private_key`, `passphrase` and
  `secret_access_key`.
- **Accounts owned by a service account** (ADR 0003): a person with the role
  `connect-admin` adds, lists and deletes them
  (`/api/v1/service-owned/accounts`); only the owning service account reads
  them, with its own token (`/api/v1/use/own`). A service that only reads its
  own accounts goes into `CONNECT_PERSON_TOKEN_SERVICES`.
- Migration `0015` adds the server kind of a target and the owner kind
  `service:`.

### Changed

- The path of an account is refused when a percent escape hides a `..` segment,
  a backslash or a control character.
- The image is built on Python 3.15.

### Known limitations

- The joint test of the platform core, papaia Me and papaia Connect that the
  README describes for every release has not been run for this version yet. It
  follows after the release; `docs/traceability.md` cites the run of 0.1.0.
- The known limitations of 0.1.0 still apply.

## [0.1.1] - 2026-12-16

Security release: the image takes further Debian fixes. The service itself is
unchanged; no configuration change is needed.

### Security

- **Debian fixes in the image.** The final stage also takes glibc
  2.41-12+deb13u6 (CVE-2026-136270), openssl 3.5.10 (CVE-2026-107494,
  CVE-2026-124709) and the shadow packages `passwd` and `login.defs`
  1:4.17.5-0+deb13u1 (CVE-2026-150246) from the Debian security archive.
  `make image-packages` checks these versions on every platform of the built
  image.

### Known limitations

- The known limitations of 0.1.0 still apply.

## [0.1.0] - 2026-11-29

First release of the connection registry of the papaia platform.

### Security

- **Image scan gate.** `make vulns` keeps the complete Trivy report per
  platform and `ci/scan_gate.py` decides from it: a CRITICAL or HIGH finding
  with a fix fails (before, only CRITICAL findings failed), one without a fix
  passes and is listed in `no-fix.txt` of the CI artifact `scan-report`
  (90 days) and in the step summary, for the monthly review in `SECURITY.md`.
  `security/exceptions.yaml` admits only entries of at most 14 days for a
  pinned third-party image digest, countersigned with name and date and
  counted from an `added` date that is not in the future. The CI job
  `scan-gate-selftest` checks the gate with seeded findings.
- **Debian fixes in the image.** The base `python:3.13-slim` is pinned to its
  current digest (Debian 13.8), which carries the fixed `zlib1g`
  (CVE-2026-85091); the final stage takes the fixed `libzstd1`
  (CVE-2026-124851) from the Debian security archive until the base digest
  carries it. `make image-packages` checks both versions on every platform of
  the built image.

### Added

- **Targets and accounts.** An administrator sets up an approved target
  (protocol, host, port, highest data class, groups that may use it); a
  person adds an own account on it, team and company accounts belong to a
  group. Whether a second person approves a target follows the platform's
  four-eyes setting; the profile `kritis` always asks for one.
- **Write-only credentials.** Every account has its own AES-256-GCM data key,
  wrapped by key files, the Transit engine of OpenBao or a hardware security
  module over PKCS#11. No route returns a credential.
- **Use without viewing.** A service gets a credential only sealed to a key
  valid for one call (hybrid post-quantum HPKE, ML-KEM-1024 with P-384) and
  opens it with the client of this package; the value never reaches a log, a
  queue or the state of a run.
- **Consent of the person.** A service works with the person's own token
  (through its gate) or with a mandate the person gave by choosing the
  service. The person can end a mandate; it stays ended until she chooses the
  service again. Every person can list which service used her accounts.
- **Brake on mass retrieval.** A service asking for credentials of too many
  persons within an hour is held until an administrator releases it.
- **Journal.** Hash chain with an HMAC-SHA384 mark under a key outside the
  database, append-only in the database, checked by `verify-journal`. A
  write-once copy to S3 with object lock or a directory (`export-journal`,
  once or at an interval) is checked by `verify-export`.
- **Audit.** Every use, write, delete and refusal leaves one `papaia.audit/1`
  row with the correlation id, delivered to the audit service over mutual TLS.
- **Error answers** in the error envelope of the platform (`error.v1`), in
  German or English.
- **Operations.** Two database logins (the schema owner only in the init
  container `connect-migrate`), TLS 1.3 with client certificates, key
  change in one step (`rotate-keys`), key ceremony for the token
  (`init-pkcs11-keys`), exit export without credentials (`export-exit`),
  metrics under `/metrics`.
- **Image** for `linux/amd64` and `linux/arm64` with SBOM, license texts and
  the package list of the base image, signed on release.
- **Traceability.** [docs/traceability.md](docs/traceability.md) lists the
  platform requirements the registry answers for with the test that proves
  each, and cites the passing joint test of the release candidates of the
  platform core, papaia Me and papaia Connect (run id, date, result, the
  sha256 of its report and the candidate commits). `make check-traceability`,
  part of `make lint`, fails on a requirement without a test or an incomplete
  citation.
- **Removal of a person who left.** `remove-person SUBJECT` removes a person's
  own accounts with their credentials and mandates, the team accounts she
  added in a group no other known person shares, and her entry in `persons`,
  with one journal entry `person-removed` and one audit row in the same
  transaction. It runs with the owner's login, is a dry run unless
  `--confirm --operator NAME --reason TEXT` is given, prints counts and ids
  only and is idempotent. Team accounts another known person shares stay.
  Services are refused (`CONNECT-FORBIDDEN`) for a removed person. The
  German operator page `docs/betrieb/ausgeschiedene-personen.md` describes
  the procedure. Migration 0014 indexes the `person-removed` entries.

### Changed

- **Name: papaia Connect.** The module is named `papaia-connect`, as in the
  naming register of papaia-kit 0.1.0: repository `Fidonis/papaia-connect`,
  image `ghcr.io/fidonis/papaia-connect`, Python package `papaia_connect`,
  audience `papaia-connect` (scope `aud-papaia-connect`), realm role
  `connect-admin`, error codes `CONNECT-*`, variables `CONNECT_*`, catalog
  entry and core profile `connect` with the services `connect`,
  `connect-migrate` and `connect-db`, the volume `connect-keys`, the database
  `connect` with the roles `connect_owner` and `connect_service`, the export
  format `papaia.connect-export/1` and the audit source `papaia-connect`. The
  sealing context, the AAD of the data key and the default key labels carry
  the new name too, so sealed hand-overs and key material of a test
  installation of an earlier build do not open; there is no installation with
  data of an earlier build to carry over.
- **Storage statement.** The journal is kept 180 days by default, with the
  reason in the catalog entry; the write-once copy follows
  (`CONNECT_WORM_RETENTION_DAYS` default 180 instead of 3650; a longer
  term stays the operator's decision and must be set before the first
  export). The categories `persons` and `mandates` are declared, and every
  category names the operator as controller with the balancing of interests,
  the legal basis for employee data and the record of Art. 30 GDPR. README
  and the operator page `docs/betrieb/journal-aufbewahrung.md` describe how
  entries leave the database after the term.
- **Static exception.** The restart with the strict OpenSSL configuration of
  the profile `kritis` is declared as `operator-config`, since the path can be
  changed through `CONNECT_OPENSSL_KRITIS_CONF`.
- **CI image artifact.** The CI artifact `image` (the built image archives,
  their metadata and SBOMs) is kept for one day instead of seven. It is only
  handed to the `vulnerabilities` job of the same run; kept longer, it filled
  the artifact storage of the organisation. The `scan-report` artifact keeps
  its 90 days.

### Fixed

- **Reproducible image.** Two builds of one commit give the same index
  digest again, as the release job requires (it compares its build with the
  digest recorded in the tag). The build stage writes no bytecode, removes
  the install records of uv (`uv_cache.json` with the install time, and its
  RECORD line) and takes the time and serial number of the SBOM in the image
  from the commit (`deploy/reproducible_build.py`); the step that upgrades
  Debian packages removes the apt and dpkg logs and the ldconfig cache. The
  image builds of the CI and the local build of the release digest use one
  BuildKit, pinned by digest (`BUILDKIT_IMAGE`, `make release-builder`),
  since another BuildKit version writes another image history.

### Dependencies

- **papaia-kit 0.1.0.** The registry is built and checked with the wheel of
  the kit release v0.1.0 (commit `b0d9d81`; `kit.lock` names the commit,
  `SOURCE_DATE_EPOCH` and the SHA-256 of the wheel, as in the `kit.lock` of
  that release). The commit check (`make check-commits`) has an optional start
  boundary; the repository has no `commit-boundary.toml`, so the check reads
  every commit of the range.

### Known limitations

- Approving targets and releasing a held service are possible through the
  interface only (`POST /api/v1/targets/<id>/approve`,
  `POST /api/v1/services/<name>/release`); there are no pages for them yet.
- There is no earlier version, so no upgrade path has been exercised yet.
- The automatic truncation of the journal after the 180-day term follows in a
  later version, within 90 days after this release. Until then nothing is
  removed from the journal automatically.

[0.3.0]: https://github.com/Fidonis/papaia-connect/releases/tag/v0.3.0
[0.2.0]: https://github.com/Fidonis/papaia-connect/releases/tag/v0.2.0
[0.1.1]: https://github.com/Fidonis/papaia-connect/releases/tag/v0.1.1
[0.1.0]: https://github.com/Fidonis/papaia-connect/releases/tag/v0.1.0
