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
- **Profile `kritis`** (`CONNECTIONS_PROFILE=kritis`) for critical
  infrastructure: four eyes always, no target without TLS, a key service
  instead of key files, no automatically created keys.
- **Use per service.** The owner decides which services of the platform may
  use an account; by default all of them. Every hand-over is recorded without
  its value.

The service runs as a core service of the platform. Development: `make lint
test`.

## License

MIT, see [LICENSE](LICENSE).
