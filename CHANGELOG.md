# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `RELEASING.md` (release checklist) and `scripts/check_versions.sh`, which CI
  runs to keep `setup.py`, `__version__` and this changelog in agreement.

## [1.0.0] - 2026-12-01

First tagged release. Everything below is what the package ships as of this
version; earlier, untagged versions (0.1.0 to 0.1.2) were only ever installed
from `main`.

### Added
- Parsing of Intel TDX quotes (`tdx-print`): header, TD report body, QE
  report, signature data and the embedded PCK certificate chain with its SGX
  extensions (FMSPC, TCB components).
- Full quote verification (`tdx-verify`, `verify_quote_bytes`): ECDSA
  signature checks (P-256 and P-384), X.509 chain validation to the Intel
  SGX root with CRL checking, Quoting Enclave identity verification and TCB
  level matching with combined TCB status evaluation.
- Collateral handling: automatic retrieval from the Intel Provisioning
  Certification Service (root CA certificate, PCK and root CRLs, TCB info,
  QE identity, `standard`/`early` update levels), with a local certificate
  directory for offline reuse. SGX extensions are taken from the PCK chain
  when collateral does not carry them.
- Policy engine (`AttestationPolicy`, `validate_quote_with_policy`):
  `exact_match`, `min_value`, `max_value`, `allow_list`, `deny_list`,
  booleans, nested fields, top-level rule shorthand, report-data binding and
  detailed per-field failure reporting; policies are not mutated during
  evaluation.
- Structured logging with `-v`/`--quiet`/`--log-file` on every command.
- Test suite (pytest) and GitHub Actions running tests and pre-commit.

### Fixed
- PCK certificate chain parsing of URL-encoded chains returned by the PCS.
