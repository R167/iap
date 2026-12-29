# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.7] - 2026-12-28

### Changed

- `iap expose` moves to the new instance of the tunnel service when the old one announces that it stops, and requests in flight finish on the old connection instead of being cut. Needs a service that supports it (query parameter `handover=1`); with an older one nothing changes.

## [0.1.6] - 2026-12-23

### Changed

- After a login in the browser, the tab goes on to a page of the issuer if it
  names one in `done`, instead of ending on a plain text from `127.0.0.1`.

## [0.1.5] - 2026-12-21

### Added

- `identity.ParsePrincipal` and `Verifier` accept
  `agent:k8s:<cluster>:<namespace>/<account>`, a Kubernetes workload named by
  its ServiceAccount, beside `agent:k8s:<cluster>:<name>`.

## [0.1.4] - 2026-12-21

### Added

- `iapclient.ForbiddenError.AllowURL`: the page where you can allow the agent on
  the host yourself. It is set only for an `https` page on the issuer's host.

### Changed

- When you haven't allowed an agent on a site yet, `iap curl` and `iapclient`
  say so and give the page to do it on, instead of asking for a grant.
- `iap login` ends with the page where you choose the agent's sites, instead of
  saying that hosts still need a grant.

## [0.1.3] - 2026-12-17

### Added

- `iapclient.UpdateStateFile` changes part of `config.json` under its lock.

### Fixed

- A cached access token is no longer reused past its expiry after the machine
  was suspended (Linux): expiry is checked against wall-clock time.
- `iap expose` started under `nohup` keeps running when the terminal closes; it
  used to exit with status 0.
- Two programs saving at the same moment no longer lose one of the writes to
  `config.json` or `credentials.json`.
- `iap curl` for a program with no registration says so, and lists the programs
  that have one, instead of refusing the URL's host. `iap expose` lists them
  too.
- macOS: a locked Keychain, or denied access to it, is reported as that instead
  of as a missing credential with the advice to log in again. `iap expose` now
  retries it.
- The documentation no longer says `iap expose` renews its connection without
  dropping requests: whatever is still open when its connection reaches 15
  minutes is cut.

## [0.1.2] - 2026-11-14

### Added

- `identity` package, for services behind the proxy: verifies the signed
  `X-IAP-Identity` header and returns the caller's principal. Keys come from a
  fixed JWKS document (`StaticJWKS`) or are fetched and cached from a URL
  (`RemoteJWKS`). Standard library only.

## [0.1.1] - 2026-11-11

### Changed

- JSON encoding uses plain `encoding/json/v2` defaults. Files and wire messages
  written by earlier versions still load.

### Fixed

- A `credentials.json` holding `null` is read as empty instead of panicking
  when a credential is saved over it.

## [0.1.0] - 2026-11-11

### Added

- `iap` command: `login` (browser or `--headless`), `curl`, `expose`, `status`
  and `logout`.
- `iapclient` package: an `*http.Client` that authenticates to hosts behind the
  proxy on its own.
- `expose` package: the tunnel client behind `iap expose`, and its wire
  protocol.
- Release binaries for Linux and macOS (amd64, arm64) with `SHA256SUMS` and
  signed build-provenance attestations.

[unreleased]: https://github.com/R167/iap/compare/v0.1.7...HEAD
[0.1.7]: https://github.com/R167/iap/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/R167/iap/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/R167/iap/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/R167/iap/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/R167/iap/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/R167/iap/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/R167/iap/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/R167/iap/releases/tag/v0.1.0
