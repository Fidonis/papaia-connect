# 0001: certifi (MPL-2.0) in the service image

Status: accepted (countersigned by the security officer, 2026-11-25)
Date: 2026-11-21

## Context

The license policy of the platform allows weak copyleft at run time only
unmodified, as a separate file or dynamically loaded, with an exception entry
per package version. `httpx` depends on `certifi`, which is licensed under
MPL-2.0 and ships the Mozilla CA bundle.

## Decision

`certifi` stays a dependency of the image under an entry in
`license-exceptions.toml`:

- it is installed as its own package from the lock file (version and hash
  pinned) and never changed;
- the service reads its CA bundle as a data file; no file of it is copied
  into own code;
- the image carries its full license text under
  `/usr/share/licenses/papaia-connections/texts/`;
- every new version needs a new entry; the entry expires on 2027-05-20.

## Consequences

The license check of the CI passes only with the entry for the locked
version. Dropping `certifi` would mean replacing the CA handling of `httpx`,
which brings no benefit over the unmodified bundle.
