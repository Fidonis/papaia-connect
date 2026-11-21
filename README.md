# papaia Connections

Connection registry of the papaia platform: a person, a team or the
company adds an account for a mail server, a calendar, a database or another
target once, and every service of the platform may use it within the same
rights.

- **Approved targets.** An administrator sets up a target (protocol, host,
  port, highest data class, groups that may use it). One administrator
  suffices; with `CONNECTIONS_FOUR_EYES=true` a second one approves it.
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
  the service role may only read and append. `python -m
  papaia_connections.main verify-journal` checks chain and marks.
- **The person's own token.** A service's gate exchanges the person's
  standing grant for a token meant only for the registry
  (`CONNECTIONS_DELEGATE_CLIENTS`); the person then comes from the token, not
  from the request. Without it a service needs a mandate: choosing a service
  creates one, it ends after `CONNECTIONS_MANDATE_DAYS` unless the person is
  active, and the person can end it (`/api/v1/me/mandates`). Under `kritis`
  mandates end within 30 days and a service with a gate never works without
  the person's token.
- **Write-once copy of the journal.** `python -m papaia_connections.main
  export-journal` copies the entries after the last copied one as a batch
  (one JSON object per line) to an S3-compatible bucket with object lock
  (retention COMPLIANCE, `CONNECTIONS_WORM_RETENTION_DAYS`, default 3650) and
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

The service runs as a core service of the platform. Development: `make lint
test`; against the development database `make test-live`, against SoftHSM2
`make test-hsm`, against an S3 server with object lock `make test-s3` (both
in containers).

## Continuous integration

`.github/workflows/ci.yml` holds the mandatory checks; every job runs make
targets only:

| Job | Target | Checks |
|---|---|---|
| lint | `lint-style` | ruff, yamllint, shellcheck, hadolint |
| typecheck | `typecheck` | mypy `--strict` |
| test | `test` | unit tests |
| conformance | `check-static` | static suite of papaia-kit over `src/` (exceptions in `static-exceptions.toml`) |
| licenses | `check-licenses` | licenses of the locked packages and of the images against the policy of papaia-kit (exceptions in `license-exceptions.toml`), `THIRD_PARTY_LICENSES.md` current |
| words | `check-words` | denied terms in every tracked and new file |
| pr-title | `check-pr-title` | Conventional Commits title (`PR_TITLE`) |
| secrets | `secrets` | secret scan over the full history |
| image | `image sbom` | image for `linux/amd64` and `linux/arm64` as OCI archive, CycloneDX SBOM per platform |
| vulnerabilities | `vulns` | no critical finding in the image |
| publish (tags `v*` only) | `publish` | push by tag, signature on the digest, SBOM attestation per platform |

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
its version and the SHA-256 of each file, and the tests compare both.

## Third-party components

[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) is generated with `make
notice` from the lock file and `licenses/images.json`.

## License

MIT, see [LICENSE](LICENSE).
