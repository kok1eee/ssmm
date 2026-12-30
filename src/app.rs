use anyhow::{Result, anyhow, bail};

use crate::config::prefix_root;
use crate::ssm::env_key_to_ssm_tail;

/// True when `name` falls inside `<prefix_root>/ssmm` — ssmm's own metadata
/// namespace (`<prefix>/ssmm/manifests/<app>`, the legacy `<prefix>/ssmm/manifest`).
/// That data is normally managed by IaC (e.g. Terraform), never by `ssmm put/delete`.
fn is_reserved_under(prefix_root: &str, name: &str) -> bool {
    let reserved = format!("{}/ssmm", prefix_root.trim_end_matches('/'));
    name == reserved || name.starts_with(&format!("{reserved}/"))
}

fn is_within_prefix(prefix_root: &str, name: &str) -> bool {
    if name.split('/').any(|seg| seg == "." || seg == "..") {
        return false;
    }
    let root = prefix_root.trim_end_matches('/');
    name == root || name.starts_with(&format!("{root}/"))
}

/// Refuse mutations that target anything outside the configured prefix, or
/// inside the reserved `<prefix>/ssmm` metadata namespace, so `put`/`set`/
/// `delete`/`tag`/`migrate` cannot touch another team's parameters or fight
/// IaC-managed manifests (nor wipe them with `delete -r` on a parent prefix).
pub fn ensure_mutable(name: &str) -> Result<()> {
    let root = prefix_root();
    if !is_within_prefix(root, name) {
        bail!(
            "refusing to modify {name}: outside configured prefix {}",
            root.trim_end_matches('/')
        );
    }
    if is_reserved_under(root, name) {
        bail!(
            "refusing to modify {name}: {}/ssmm/* is reserved ssmm metadata (manifests), managed by IaC/Terraform; change it there instead",
            root
        );
    }
    Ok(())
}

pub fn detect_app_from_cwd() -> Result<String> {
    let pwd = std::env::current_dir()?;
    let name = pwd
        .file_name()
        .ok_or_else(|| anyhow!("cannot determine CWD basename"))?
        .to_string_lossy()
        .into_owned();
    Ok(name.replace('_', "-"))
}

pub fn resolve_app(app: Option<String>) -> Result<String> {
    match app {
        Some(a) => Ok(a),
        None => detect_app_from_cwd(),
    }
}

/// List / Exec 用。空 Vec なら CWD から単一 app を推定、
/// 複数指定なら順序保持で返す (重複は除去、値は trim)。
pub fn resolve_apps(apps: Vec<String>) -> Result<Vec<String>> {
    if apps.is_empty() {
        return Ok(vec![detect_app_from_cwd()?]);
    }
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(apps.len());
    for a in apps {
        let a = a.trim().to_string();
        if a.is_empty() {
            return Err(anyhow!("--app received empty value"));
        }
        if seen.insert(a.clone()) {
            out.push(a);
        }
    }
    Ok(out)
}

pub fn app_prefix(app: &str) -> String {
    format!("{}/{}", prefix_root(), app)
}

pub fn resolve_param_name(key: &str, app: Option<String>) -> Result<String> {
    if key.starts_with('/') {
        return Ok(key.to_string());
    }
    Ok(format!(
        "{}/{}",
        app_prefix(&resolve_app(app)?),
        env_key_to_ssm_tail(key)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn within_prefix_rejects_other_teams_and_traversal_like_prefixes() {
        assert!(is_within_prefix("/myteam", "/myteam"));
        assert!(is_within_prefix("/myteam", "/myteam/app/key"));
        assert!(is_within_prefix("/myteam/", "/myteam/app/key"));
        assert!(!is_within_prefix("/myteam", "/other/app/key"));
        assert!(!is_within_prefix("/myteam", "/myteam2/app/key"));
        assert!(!is_within_prefix("/myteam", "/myteam/../other/x"));
        assert!(!is_within_prefix("/myteam", "relative"));
    }

    #[test]
    fn reserved_namespace_matches_only_ssmm_subtree() {
        assert!(is_reserved_under("/myteam", "/myteam/ssmm"));
        assert!(is_reserved_under("/myteam", "/myteam/ssmm/manifest"));
        assert!(is_reserved_under("/myteam", "/myteam/ssmm/manifests/myapp"));
        assert!(is_reserved_under(
            "/myteam/",
            "/myteam/ssmm/manifests/myapp"
        ));
        assert!(!is_reserved_under("/myteam", "/myteam/myapp/ssmm"));
        assert!(!is_reserved_under("/myteam", "/myteam/ssmm-app/foo"));
        assert!(!is_reserved_under("/myteam", "/other/ssmm/manifest"));
        assert!(!is_reserved_under("/myteam", "/myteam/myapp/key"));
    }

    #[test]
    fn resolve_apps_preserves_order() {
        let out = resolve_apps(vec!["a".into(), "b".into(), "c".into()]).unwrap();
        assert_eq!(out, vec!["a", "b", "c"]);
    }

    #[test]
    fn resolve_apps_dedupes_keeping_first_occurrence() {
        let out = resolve_apps(vec!["a".into(), "b".into(), "a".into(), "c".into()]).unwrap();
        assert_eq!(out, vec!["a", "b", "c"]);
    }

    #[test]
    fn resolve_apps_trims_whitespace() {
        let out = resolve_apps(vec!["  a  ".into(), "b".into()]).unwrap();
        assert_eq!(out, vec!["a", "b"]);
    }

    #[test]
    fn resolve_apps_rejects_empty_value() {
        let err = resolve_apps(vec!["a".into(), "".into()]).unwrap_err();
        assert!(err.to_string().contains("empty"));
    }

    #[test]
    fn resolve_apps_rejects_whitespace_only_value() {
        let err = resolve_apps(vec!["a".into(), "   ".into()]).unwrap_err();
        assert!(err.to_string().contains("empty"));
    }
}
