# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.1] - 2026-12-23

### Fixed

- A plain HTTP port was not recognised with some combinations of Python and OpenSSL

## [0.1.0] - 2026-12-23

### Added

- Shows the certificates the server sends, with a small built-in X.509 reader
- Names the fault: missing intermediate, unknown root, self-signed, expired, not yet valid, host name mismatch, broken chain, refused handshake
- `--complete` downloads the missing CA certificates, proves the result with a real handshake and writes a full chain file
- `--connect` to test an origin server behind a CDN, `--cafile`, JSON output
- Notes about clients without SNI, chain order and a root that is sent without need
