# Changelog

All notable changes to the Cloudillo server (`cloudillo-rs`), the container image and the crates
are listed here. Web client changes are in the
[cloudillo changelog](https://github.com/cloudillo/cloudillo/blob/main/CHANGELOG.md); both share
the version number `X.Y.Z`. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); how releases are cut is in
[README.md](README.md#releasing).

Every release has a **Security** section: security fixes and hardening, with links to the
advisories published under this repository's
[GitHub security advisories](https://github.com/cloudillo/cloudillo-rs/security/advisories)
as described in [SECURITY.md](SECURITY.md). `release.sh` refuses a tag whose version has
no section here.

## [0.8.23] - 2026-12-15

### Security
- Bundled SQLite updated (`libsqlite3-sys` 0.40) for CVE-2026-119375 (RUSTSEC-2026-0459).
- Federation and push refuse private and loopback IP addresses (SSRF).
- Inbound federated actions are checked for audience and signing-key expiry.
- Federation keys are algorithm-prefixed; the peer policy fails closed.
- Share-link codes are stored hashed (`ref_hash`); sessions can be revoked.
- Unscoped API keys cannot be given an expiry past the `auth.remember_days` cap.
- Scoped API keys: several roots per key, binding to a member, rate tiers; device-scoped keys.
- SMTP requires STARTTLS before authentication.
- Untrusted bundled apps and unknown stored file types are served sandboxed.
- Media and PDF tools run through `run_tool` with `prlimit` resource limits.
- Names containing invisible or bidi control characters are rejected.
- Security alerts for sign-ins from a new network and for API key changes.
- Adapters refuse to open a database whose schema is newer than the binary.

### Added
- Notification inbox with per-category push and e-mail settings, calendar alarms, and a
  "shared with me" file list.
- `GET /api/me/summary`: unread and notification counts in one call.
- File version history: named versions, version delete, retention policy
  (`file.version_*` settings) and authorship.
- Device pairing by QR code, scope sets, and an upload-profile setting (`file.profiles`).
- Posts can be held for moderation; new `POST:IMG`, `POST:VIDEO` and `POST:DOC` action subtypes.
- Owner stars, post hashtags, and profile lists sorted by role.
- File lists: sort by size and a folders-first option.
- Large CRDT updates go over an HTTP side channel.
- Profiles: contact refresh, expiry of unknown profiles (`profile.unknown_expire_days`),
  re-sync, and garbage collection for the administrator; public profile settings
  (default relation, connection mode, followers).
- `X-Cloudillo-Version` response header and the `E-CORE-NOROUTE` error code.
- The site shell receives the owner's profile type.

### Changed
- **Breaking REST changes**: the API follows REST naming conventions, enums travel as words
  (visibility included), and the second-degree visibility level is gone.
- Every non-2xx answer from a peer maps through one status contract.
- Clients and peers tolerate unknown fields, statuses and versions (compat rules in
  `docs/compat-rules.md`, registry in `COMPAT.md`).
- Auth DB schema v16.
- `redb` 4.5.
- `release.sh` also publishes a GitHub release for the web client.

### Fixed
- The `last_seen_at` timestamp is saved when a user disconnects.
- Recent and modified file sorts page correctly when items fall back to creation time.
- `mask_email` no longer panics on multi-byte characters.
- `Retry-After` is exposed to cross-origin clients.
- Missing timestamp columns on the API keys table.
- Legacy text-push `created_at` values are migrated to epoch time.
- The Docker build fails when the frontend postinstall leaves fonts missing.

## [0.8.22] - 2026-10-30

### Security
- Audit log of authentication and administration events (auth DB v7): `GET /api/auth/audit` for
  the tenant, `GET /api/admin/audit` and `GET /api/admin/audit.csv` for the administrator.
- TOTP two-factor authentication, enforceable with the `auth.mfa` setting (auth DB v8).
- Tenant suspension and expiry (auth DB v9).
- Content-Security-Policy on API JSON responses.
- Registration can be switched off.
- The shell and published sites send a Content-Security-Policy without
  `script-src 'unsafe-inline'`; the inline boot script moved to `/assets-<ver>/boot.js`.
- Pinned supply chain: base images by digest, source tarballs checked by SHA-256, pnpm by exact
  version, frontend installs with `--frozen-lockfile` only, CI actions by commit SHA.
  `deny.toml` (licences, bans, sources) checked by `cargo deny check`; a coverage report in
  CI; native image components listed in `sbom/native-components.cdx.json`.
- Signed releases: `release.sh` builds the image from the tag, publishes CycloneDX SBOMs and
  test evidence, and signs the image, the SBOM attestation and `SHA256SUMS` with the project's
  `cosign` key (`cosign.pub`). Verification steps are in [DOCKER.md](DOCKER.md#verifying-a-release).
- [SECURITY.md](SECURITY.md): vulnerability reporting, coordinated disclosure, supported versions.
- `auth.session_timeout` (default 24 h) is enforced through the `auth_time` claim, including
  for API-key chains and QR approval: once it runs out the session cannot be renewed and the
  user is logged out. API keys store their creator's login time (auth DB v10).
- `auth.remember_days` (default 30, 0 disables) limits the lifetime of unscoped API keys.
- Security alert e-mails to `audit.alert_email`: ban, MFA reset, suspension, purge, global
  settings change, failed backup, repeated login failures. A change of the address is also
  reported to the previous address.
- Federation peer policy `federation.peers`: open, allowlist or off, with `*.domain` wildcards.
- DNSSEC validation of federation DNS, opt-in via `ENABLE_DNSSEC` (needs a resolver that
  passes DNSSEC records).
- Server-wide push switch `notify.push_allowed`.
- The storage quota `limits.max_storage_gb` is enforced (507 `E-FILE-QUOTA`).

### Added
- Online backup: per-store consistent snapshots (taken one after another) into `BACKUP_DIR`
  (default `$DATA_DIR/backup`), daily at `backup.time`
  (keeping `backup.keep` snapshots) or on demand with `POST /api/admin/backup`; status at
  `GET /api/admin/backup`. Offline restore with `cloudillo restore <snapshot-dir> [--force]`.
  See [DOCKER.md](DOCKER.md#backup-and-restore).
- Release script `release.sh` and this changelog.
- Trash auto-purge after `file.trash_retention_days` (default 30). **Existing trash older than
  30 days is purged on the first start.**
- `onboarding.community` and `map.tile_sources` settings.
- `GET /.well-known/cloudillo/tenant`: on-demand TLS `ask` endpoint for a reverse proxy.

### Changed
- Licence: MPL-2.0.
- A second server on the same `DB_DIR` refuses to start (lock file `DB_DIR/cloudillo.lock`).
- The Dockerfile builds release tags (`RS_REF` / `FRONTEND_REF` default to the release tag);
  `OPALUI_REF` is gone, opalui comes from npm, pinned by the frontend lockfile.
- `MODE=proxy` serves plain HTTP and does no ACME work.
- Idle CRDT documents are evicted from memory.
- A peer protocol mismatch is recorded in the audit log.

## [0.8.21] - 2026-10-20

First version listed in this changelog; earlier changes are in the git history.

### Security
- Not tracked before this changelog; see the git history.
