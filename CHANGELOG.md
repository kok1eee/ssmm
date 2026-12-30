# Changelog

## v1.0.0

- **Breaking:** remove `ssmm sync` (`.env` file output). ssmm is now exec-mode only: use `ssmm exec` (or generate a drop-in with `ssmm migrate-to-exec` / `ssmm onboard`); secrets are no longer written to disk. Units that still run `ExecStartPre=ssmm sync ...` fail to start until migrated with `ssmm migrate-to-exec`.
- `put`/`set`/`onboard`: validate environment keys (ASCII letters, digits, `_`, `-`, `.`) and collapse duplicate keys by SSM parameter tail (last wins) before putting; `put` rejects combining `--env` with `KEY=VALUE` args.
- `migrate --delete-old`: write the backup dump into a fresh 0700 directory as a new 0600 file (no predictable `/tmp` path, no chmod race, no symlink following, fsync failures propagated, partial backups cleaned up); the path is now `<temp_dir>/ssmm-migrate-backup-<pid>-<nanos>/backup.json`.
- `set`: restore terminal echo when interrupted with SIGINT during the secret prompt; validate trimmed keys consistently.
- Prefix validation now allows only ASCII letters, digits, `/`, `-`, `_`, `.` (blocks newline/whitespace systemd drop-in injection); systemd drop-in values are escaped and command lines sanitized.
- `migrate-to-exec` no longer initializes the AWS SDK (it is local-only); all other commands (including `onboard`) initialize the client lazily.
- `exec --strict`: missing overlay parameters are reported separately from key conflicts (message: `missing overlay parameter(s)`).
- `.env` input parser (used by `put --env` / `onboard --env`) handles leading `export `, inline comments, single quotes, and basic double-quote escapes.
- Mutation guards: `put`/`set`/`onboard`, `delete` (single and `-r`, including recursive deletes of a parent prefix), `tag add`/`tag remove`, and `migrate` (destination and `--delete-old` source) now refuse to modify paths outside the configured `--prefix` (e.g. another team's namespace) and anything under the reserved `<prefix>/ssmm/*` metadata namespace (Terraform/IaC-managed manifests); reads still work. The `migrate --delete-old` backup guard runs before any backup is written.
- `check --show-values` requires `--values`; `tag remove` trims tag keys and rejects the reserved `app` tag after trimming.
- Internal cleanup: shared CLI option groups (`#[command(flatten)]`), shared type/tag selection helper, shared drop-in resolution, shared manifest validation/dedup, shared list-entry collection, single `RuntimeConfig`, removed unused put tuple field and `print_entry` wrapper.

## v0.12.0

- Add `--allow-override KEY` (repeatable/comma-separated) for `exec`/`sync`: with `--strict`, allow intentional cross-app or overlay key overrides for the listed keys.

## v0.11.0

- Add per-app manifests at `<prefix>/ssmm/manifests/<app>` (JSON array of fully resolved paths).
- Keep the legacy `<prefix>/ssmm/manifest` as a fallback only for apps without a per-app manifest; fallback happens only on ParameterNotFound, never on invalid JSON or permission errors.
- Add per-app manifest parser tests and documentation for the new layout.

## v0.10.6

- Fail under `--strict` when the overlay manifest is missing.
- Documentation: fully resolved manifest paths, corrected CLI flag and Rust version.

## v0.10.5

- Build release binaries against musl for static compatibility with Amazon Linux 2023.

## v0.10.4

- Split organization-specific examples/docs out of the public repository.
- Add release workflow building Linux x86_64 and aarch64 binaries with sha256.

## v0.10.3

- Allow manifest entries under `/shared/<key>` (useful with `--no-shared` to opt in to specific shared values).

## v0.10.2

- Add `--no-manifest` and overlay label.
