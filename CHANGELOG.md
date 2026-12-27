# Changelog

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
