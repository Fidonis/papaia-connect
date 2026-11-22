# Contributing to papaia Connections

Thanks for considering a contribution to papaia Connections! This document
describes how to file issues, propose changes, and what is expected from
contributors.

## Code of Conduct

Please follow common sense: be kind, assume good intent, and keep discussions
focused on the project.

## Where to ask questions

- **General questions, ideas, brainstorming** → [GitHub Discussions](https://github.com/Fidonis/papaia-connections/discussions)
- **Bugs, feature requests, documentation issues** → [GitHub Issues](https://github.com/Fidonis/papaia-connections/issues), using the [issue templates](https://github.com/Fidonis/papaia-connections/issues/new/choose)
- **Security vulnerabilities** → e-mail to `security@fidonis.de`, never a public issue (see [SECURITY.md](SECURITY.md))

## Reporting bugs and requesting features

We use GitHub Issue Forms. When you click *New issue*, you'll see these entry
points:

- **Bug report** — for reproducible bugs
- **Feature request** — for new functionality or enhancements
- **Documentation** — for missing, wrong, or unclear docs
- **Questions and ideas** (link) — redirects to Discussions

Each form prefills the right labels and structure, so please use them rather
than blank issues. Maintainers add a `priority:` label and, for integration
work of the platform, a `stage:` label.

## Pull request workflow

1. Open or comment on the issue you intend to work on, so duplicate effort can
   be avoided.
2. Create a feature branch from the open `releases/<x.y.z>` branch (or from
   `main` for a change outside the next release; ask in the issue if unsure).
   Branch naming:
   - `feat/<short-name>` — new features
   - `fix/<short-name>` — bug fixes
   - `docs/<short-name>` — documentation
   - `refactor/<short-name>` — refactoring without behavior change
   - `test/<short-name>` — adding or fixing tests
   - `ci/<short-name>` — CI/CD changes
   - `chore/<short-name>` — maintenance
3. Make your change in small, reviewable commits. Every commit carries a
   `Signed-off-by:` line (`git commit -s`), author and committer use an
   `@fidonis.de` address, and no `Co-authored-by:` trailer is allowed.
   `make check-commits RANGE=releases/<x.y.z>..HEAD` checks author,
   committer, sign-off and wording; run it before you push.
4. Open a pull request against the branch you started from. The PR template is
   filled in automatically; please complete each section, especially **Linked
   issues** (`Closes #<n>`), **Type of change**, and **Test plan**.
5. CI runs every job of `.github/workflows/ci.yml` (see the
   [README](README.md#continuous-integration)). Address any failures. Once
   green, request a review.
6. PRs are merged via **Squash & Merge**. The PR title becomes the squash
   commit message — make sure it follows Conventional Commits (see below).
   Issues closed by a PR into `releases/<x.y.z>` get the label
   `merged-to-milestone` and are closed when the release is published.
   Maintainers merge a `releases/<x.y.z>` branch into `main` with a merge
   commit when the release is cut, so the individual PRs stay visible in the
   history.

## Commit and PR title convention

We use [Conventional Commits](https://www.conventionalcommits.org/) for PR
titles, which are squashed into the merge commit. This drives release notes
(via release-drafter) and version bumps automatically.

Format: `<type>[(<scope>)][!]: <subject>`

| Type | Use for |
|---|---|
| `feat` | New user-facing feature (minor version bump) |
| `fix` | Bug fix (patch version bump) |
| `docs` | Documentation changes |
| `refactor` | Code change that neither fixes a bug nor adds a feature |
| `perf` | Performance improvement |
| `style` | Formatting only, no code change |
| `test` | Adding or fixing tests |
| `ci` | CI configuration |
| `build` | Build system / dependencies |
| `chore` | Maintenance tasks |
| `revert` | Reverts a previous commit |

Examples:

- `feat(register): let modules use credentials without viewing them`
- `fix(journal): reject an entry whose mark does not match`
- `docs: describe the key ceremony for the token`
- `feat!: require mutual TLS in every profile`

A `!` after the type or scope marks a **breaking change** and triggers a major
version bump. The subject must be lowercase, in imperative mood (*"add"*, not
*"added"* or *"adds"*), without a trailing period, at most 100 characters and
free of denied terms. `make check-pr-title` (job `pr-title`) enforces this.

## Local checks

Every CI job runs a make target, so the same checks run locally:

```bash
uv sync                 # dependencies, including the vendored papaia-kit
make lint               # every static check
make test               # unit tests
make ci-local           # every job of the workflow, protocol in dist/ci-l/
```

Tests against live backends: `make test-live` (development database),
`make test-hsm` (SoftHSM2), `make test-s3` (S3 with object lock).
`make help` lists every target.

## License of your contributions (Inbound = Outbound)

This project is published under the [MIT license](LICENSE). By submitting a
pull request, comment with a code suggestion, or any other contribution to
this repository, **you agree that your contribution is licensed under the same
MIT license** that the project itself uses ("Inbound = Outbound"). No separate
Contributor License Agreement (CLA) is required.

You also confirm that:

- You have the right to license the contribution under MIT — either because
  you wrote it yourself, or because the original author has explicitly
  licensed it under a compatible permissive license (MIT, BSD-2-Clause,
  BSD-3-Clause, Apache-2.0, ISC) and you preserve the original attribution.
- Your contribution does not knowingly infringe a third party's copyright,
  patent or trademark.

### Copyleft licenses are not accepted

To keep the project freely redistributable under MIT, **contributions
containing or directly depending on code under a copyleft license are not
accepted** without prior written approval from the Fidonis management. This
includes GPL, LGPL, AGPL, MPL 2.0 (when the project would become a covered
work), SSPL, OSL and EUPL. The job `licenses` checks the locked packages and
the images against the policy of papaia-kit; justified exceptions are recorded
in `license-exceptions.toml` with an ADR under `docs/adr/`.

## Trademarks

"Fidonis", "papaia" and "papaia-connections" are trademarks of Fidonis GmbH
(in Gründung). See [TRADEMARK.md](TRADEMARK.md) for the rules on how you may
and may not use them.

---

Thanks again for contributing!
