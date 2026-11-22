# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Release notes are generated automatically by [release-drafter](https://github.com/release-drafter/release-drafter)
based on merged pull requests; this file mirrors the published releases.

## [Unreleased]

### Added
- CI pipeline and image build: lint, type check, tests, conformance suites of
  papaia-kit, license and secret checks, multi-arch image with SBOM,
  vulnerability scan, signed publish on tags (#1).
- Catalog entry `connections` and the minimum standard of the credential
  store (#2).
- Use of credentials by a service without viewing them (#3).
- The registry follows the platform four-eyes setting `approvals.four_eyes`
  (#4).

[Unreleased]: https://github.com/Fidonis/papaia-connections/commits/main
