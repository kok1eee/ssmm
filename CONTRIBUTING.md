# Contributing

- `cargo fmt --all -- --check`
- `cargo clippy --all-targets -- -D warnings`
- `cargo test --all-targets`
- Keep the CLI generic; do not hardcode organization paths, account IDs, or secrets in code/tests/docs.
- Never print SSM parameter values in logs or errors.
