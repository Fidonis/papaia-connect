# papaia Connections

Connection registry of the Fidonis AI Plattform: a person, a team or the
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
  files (RFC 5649 key wrap) or the Transit engine of OpenBao; an HSM fits the
  same port. A service gets them only sealed with hybrid post-quantum HPKE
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

The service runs as a core service of the platform. Development: `make lint
test`.

## License

MIT, see [LICENSE](LICENSE).
