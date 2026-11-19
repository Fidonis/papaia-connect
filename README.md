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
- **Credentials** are write-only. At rest they are Fernet tokens
  (`cryptography`, `MultiFernet` for online rotation of the master key). A
  service gets them only sealed with HPKE (RFC 9180: X25519, HKDF-SHA256,
  AES-256-GCM) to a key that is valid for one call.
- **Use per service.** The owner decides which services of the platform may
  use an account; by default all of them. Every hand-over is recorded without
  its value.

The service runs as a core service of the platform. Development: `make lint
test`.

## License

MIT, see [LICENSE](LICENSE).
