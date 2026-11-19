# Third-party licenses

Components added to this repository with the license checked at the source
(the package's license metadata and the license file of its repository).
Allowed per the dependency policy of the platform: MIT, MIT-0, BSD, 0BSD,
ISC, Apache-2.0, PSF-2.0, Python-2.0, PostgreSQL, CC0-1.0, Unlicense, Zlib;
GPL, AGPL and LGPL are excluded.

## Python

| Package | Version | License | Source checked | Reason |
|---|---|---|---|---|
| python-pkcs11 | 0.10.1 | MIT | PyPI metadata `License-Expression: MIT`; `LICENSE` of github.com/pyauth/python-pkcs11 | PKCS#11 binding of the key provider `pkcs11` (extra `hsm`, dev group) |
| asn1crypto | 1.5.1 | MIT | PyPI classifier "MIT License"; `LICENSE` of github.com/wbond/asn1crypto | dependency of python-pkcs11 |

## Container images and system packages (tests only, not shipped)

| Component | Version | License | Source checked | Reason |
|---|---|---|---|---|
| `softhsm2` (Debian package) | 2.6.1-3 | BSD-2-Clause | `/usr/share/doc/softhsm2/copyright` in the test image | PKCS#11 token of `make test-hsm` |
| `python` | 3.13-slim (by digest) | PSF-2.0 | as in the service image | base of the test image |
| `chrislusf/seaweedfs` | 4.50 (by digest) | Apache-2.0 | `LICENSE` of github.com/seaweedfs/seaweedfs and its license in the GitHub API (`Apache-2.0`) | S3 server with object lock of `make test-s3` |
