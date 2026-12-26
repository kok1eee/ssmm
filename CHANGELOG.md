# Changelog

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
