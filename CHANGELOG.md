# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0-alpha.1] - 2026-12-04

First pre-release: the decision engine and its coverage tests. There is no Java agent and no
installable package yet.

### Added

- Decision engine (`native/`, Rust): maps Java (JCA) and Bouncy Castle algorithm names onto the
  lexcipher policy registry and evaluates them with `lexcipher-format` (v0.2.1), the same code the
  OpenSSL provider uses.
- Algorithm inventory (`tests/inventory/`, `tools/inventory/`): every service of Temurin 8, 11,
  17, 21, 25 and 26 and of Bouncy Castle 1.87, checked in CI; names outside the OpenSSL registry
  are listed with a reason in `tests/inventory/unmapped.txt`.
- Composition tests: every part of a name (digest, cipher, KDF, key) can deny it.

### Security

- `p384` 0.14: avoids `crypto-bigint` 0.5 (RUSTSEC-2026-0387).

[Unreleased]: https://github.com/lexcipher-sec/lexcipher-java/compare/v0.1.0-alpha.1...HEAD
[0.1.0-alpha.1]: https://github.com/lexcipher-sec/lexcipher-java/releases/tag/v0.1.0-alpha.1
