# Security policy

papaia Connections holds the credentials of persons, teams and the company for
every service of the papaia platform. We take every report seriously and
handle it in a coordinated way.

## Supported versions

Security fixes are issued for the latest published `0.x` release. Older `0.x`
releases receive only critical-severity fixes on a best-effort basis.

| Version | Status |
|---|---|
| `0.x` (latest) | ✅ supported |
| Older `0.x` | 🟡 critical fixes only |

A separate policy will be added once a stable `1.0` ships.

## Reporting a vulnerability

**Do not open a public issue, discussion or pull request for a security
problem.**

papaia Connections is one module of the papaia suite, and the suite has **one
intake** for all modules. Report privately by e-mail to
`security@fidonis.de`. You do not need to know which module a finding belongs
to; the security lead moves the report to the repository that owns it.

Please include:

- A clear description of the vulnerability and its impact
- Steps to reproduce (a minimal proof of concept is ideal)
- The version / commit affected, and the profile (`standard` or `kritis`) and
  key provider (key files, OpenBao Transit, PKCS#11)
- Any suggested mitigation or fix, if you have one

## What to expect

- **Acknowledgement** within 3 working days of your report.
- **Initial triage** (severity assessment, confirmation, scope) within
  10 working days.
- **Coordinated disclosure**: once a fix is ready, we publish a security
  advisory and a patched release. Embargo periods are agreed with the reporter
  on a case-by-case basis; 90 days is the default upper bound.
- **Credit**: with your permission, your name (or handle) is listed in the
  advisory and the release notes.

## Scope

Especially in scope:

- Any way to read a stored credential in clear, or to obtain it outside a
  sealed hand-over to the service it was meant for
- Any way to use an account across the boundary of its owner, group, target
  or data class, or without a valid mandate or the person's own token
- Any way to change, drop or reorder journal entries, or the write-once copy,
  without `verify-journal` / `verify-export` noticing
- Bypassing the four-eyes rule, the brake on use per service, or the limits
  of the `kritis` profile

Out of scope:

- Vulnerabilities in third-party software listed under
  [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md) — please report those
  to the respective upstream project. We ship an updated dependency as soon as
  a fix is available.
- Findings that require control over the key provider (key files, OpenBao,
  the hardware security module), the database owner login, or the platform
  catalog — these are trust anchors of the deployment by design.
