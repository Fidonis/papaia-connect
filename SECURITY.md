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

## Image scan

Every build of the image is scanned per platform (`linux/amd64`,
`linux/arm64`) by `make vulns` (CI job `vulnerabilities`). Trivy, pinned by
version and digest in the `Makefile`, writes the complete JSON report: every
severity, findings with and without a fix, nothing dropped before the decision.
The scan gate `ci/scan_gate.py` decides from that report:

| Finding | Result |
|---|---|
| CRITICAL or HIGH with a fix (`FixedVersion` set) | fails the scan, unless an entry described below covers it |
| CRITICAL or HIGH without a fix | passes; listed in `no-fix.txt`, the job log and the step summary |
| MEDIUM, LOW, UNKNOWN | counted, not gated |

**Report.** Every run uploads the artifact `scan-report` (kept 90 days, also
when the gate failed): the JSON report per platform (`image.amd64.json`,
`image.arm64.json`) and `no-fix.txt`, one tab-separated line per CRITICAL or
HIGH finding without a fix: image digest, platform, id, package, installed
version, severity. The counts per image and platform (failing, excepted,
without fix, not gated) go to the step summary (`GITHUB_STEP_SUMMARY`). Only
ids, packages, versions and severities are printed, never the titles and
descriptions of the report. Locally, `make image vulns` writes the same files
to `dist/scan/`.

**Exceptions.** The own image `ghcr.io/fidonis/papaia-connections` gets no
exception: a finding with a fix is fixed by a rebuild, a new base digest or a
package taken from the distribution (`deploy/fixed-packages.json`). An entry of
[`security/exceptions.yaml`](security/exceptions.yaml) is allowed only for a
third-party image whose distribution already ships the fixed package while the
upstream image is not rebuilt yet:

```yaml
version: 1
exceptions:
  - image: postgres@sha256:<64 hex>  # the digest a file of this repository pins
    id: CVE-YYYY-NNNNN
    package: <package name of the report>
    reason: <distribution fix available, upstream image not rebuilt yet>
    added: YYYY-MM-DD                # the day the entry is written, not later
    expires: YYYY-MM-DD              # at most 14 days after added
    approved_by: pending             # then "<name>, YYYY-MM-DD" of the countersignature
```

An entry waives nothing until the security officer has countersigned it in
`approved_by` with their name and the signing date (`<name>, YYYY-MM-DD`,
between `added` and today); placeholders such as `TODO` or `none` are refused.
It waives only from `added` to `expires`. The gate refuses an entry without a
digest, for the own image, added in the future, valid for more than 14 days,
or for a digest that no file of the repository pins any more; an expired entry
fails every run. Findings without a fix get no
entry: an entry that matches one fails the run.

**Self test.** The CI job `scan-gate-selftest` (`make scan-gate-selftest`)
runs on every push and pull request: the seeded fixable findings of
`tests/fixtures/scan-gate/fixable.json` must fail the gate, the seeded
findings without a fix of `no-fix.json` must pass it with one line each.

### Monthly review

On the first working day of each month a maintainer reads `no-fix.txt` of the
latest `vulnerabilities` run on the milestone branch (or on `main` when no
milestone is open), rebuilds the image or moves a pinned digest where a fix has
appeared meanwhile, and adds a row to this table.

| Date | Run | Counts per image | Actions |
|---|---|---|---|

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
