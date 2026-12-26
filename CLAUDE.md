# Contributor notes (ssmm)

- Rust CLI. Run `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test --all-targets` before opening a PR.
- Never print SSM parameter values. Tests must not require real AWS credentials.
- Keep the CLI generic: prefixes, app names, and manifests are supplied by users (`--prefix`, `SSMM_PREFIX_ROOT`, `--app`; no hardcoded organization paths).
- See README.md / README.ja.md for the user-facing documentation.
