# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Decision engine (`native/`, Rust): maps Java (JCA) and Bouncy Castle algorithm names onto the
  lexcipher policy registry and evaluates them with `lexcipher-format` (v0.2.1), the same code the
  OpenSSL provider uses.
- Algorithm inventory (`tests/inventory/`, `tools/inventory/`): every service of Temurin 8, 11,
  17, 21, 25 and 26 and of Bouncy Castle 1.87, checked in CI; names outside the OpenSSL registry
  are listed with a reason in `tests/inventory/unmapped.txt`.
- Composition tests: every part of a name (digest, cipher, KDF, key) can deny it.
