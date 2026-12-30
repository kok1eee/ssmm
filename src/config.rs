use anyhow::{Result, bail};
use std::sync::OnceLock;

pub const SSMM_ENV_VAR: &str = "SSMM_PREFIX_ROOT";

/// SSM PutParameter の TPS (~3) に合わせたデフォルト書き込み並列度。
/// `--write-concurrency N` で上書き可。read 系はより高くても安全。
const DEFAULT_WRITE_CONCURRENCY: usize = 3;
const DEFAULT_READ_CONCURRENCY: usize = 10;

/// All runtime configuration derived from CLI flags/env in one immutable value.
#[derive(Debug)]
pub struct RuntimeConfig {
    pub prefix_root: String,
    pub shared_prefix: String,
    pub write_concurrency: usize,
    pub read_concurrency: usize,
    pub advanced_tier: bool,
    pub kms_key_id: Option<String>,
}

static CONFIG: OnceLock<RuntimeConfig> = OnceLock::new();

fn config() -> &'static RuntimeConfig {
    CONFIG
        .get()
        .expect("config called before init (main forgot to call config::init?)")
}

pub fn prefix_root() -> &'static str {
    &config().prefix_root
}

pub fn shared_prefix() -> &'static str {
    &config().shared_prefix
}

pub fn write_concurrency() -> usize {
    config().write_concurrency
}

pub fn read_concurrency() -> usize {
    config().read_concurrency
}

pub fn advanced_tier() -> bool {
    config().advanced_tier
}

pub fn kms_key_id() -> Option<&'static str> {
    config().kms_key_id.as_deref()
}

/// Validate the SSM prefix root. It must start with `/`, have a non-empty
/// segment, and contain only ASCII letters, digits, `/`, `-`, `_` and `.`.
/// This also keeps the value safe to embed in a systemd `Environment=` line.
pub fn validate_prefix(root: &str) -> Result<()> {
    if !root.starts_with('/') {
        bail!("prefix must start with '/': got {:?}", root);
    }
    if root.len() <= 1 {
        bail!("prefix must not be empty after '/': got {:?}", root);
    }
    if !root
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
    {
        bail!(
            "prefix contains invalid characters (allowed: letters, digits, '/', '-', '_', '.'): {:?}",
            root
        );
    }
    Ok(())
}

pub fn init(
    prefix: String,
    write_concurrency: Option<usize>,
    read_concurrency: Option<usize>,
    advanced: bool,
    kms_key_id: Option<String>,
) -> Result<()> {
    let root = prefix.trim_end_matches('/').to_string();
    validate_prefix(&root)?;
    if let Some(n) = write_concurrency
        && n == 0
    {
        bail!("--write-concurrency must be >= 1");
    }
    if let Some(n) = read_concurrency
        && n == 0
    {
        bail!("--read-concurrency must be >= 1");
    }
    let cfg = RuntimeConfig {
        shared_prefix: format!("{}/shared", root),
        prefix_root: root,
        write_concurrency: write_concurrency.unwrap_or(DEFAULT_WRITE_CONCURRENCY),
        read_concurrency: read_concurrency.unwrap_or(DEFAULT_READ_CONCURRENCY),
        advanced_tier: advanced,
        kms_key_id,
    };
    CONFIG
        .set(cfg)
        .expect("config should only be set once during startup");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_prefix_accepts_safe_prefixes() {
        validate_prefix("/myteam").unwrap();
        validate_prefix("/team-1/app_v2.x").unwrap();
        validate_prefix("/a/b/c").unwrap();
    }

    #[test]
    fn validate_prefix_rejects_unsafe_prefixes() {
        for bad in [
            "", "/", "myteam", "/a b", "/a\nb", "/a%i", "/a$b", "/a;b", "/a\"b",
        ] {
            assert!(validate_prefix(bad).is_err(), "prefix {bad:?} should fail");
        }
    }
}
