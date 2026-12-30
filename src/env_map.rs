use anyhow::{Context, Result, anyhow, bail};
use aws_sdk_ssm::Client;
use aws_sdk_ssm::types::ParameterType;
use colored::Colorize;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use crate::app::app_prefix;
use crate::config::{prefix_root, shared_prefix};
use crate::ssm::{
    env_key_to_ssm_tail, get_parameter_optional, get_parameters_by_names, get_parameters_by_path,
    names_filtered_by_tags, ssm_name_to_env_key, ssm_name_to_env_key_from_root,
};

/// 旧（集約）マニフェストの SSM パラメータ名（<root>/ssmm/manifest）。値は JSON:
/// {"apps": {"<app>": ["<full parameter name>", ...]}}
///
/// 新形式のアプリ別マニフェストが無いアプリのフォールバックとしてのみ読む。
pub fn manifest_param_name() -> String {
    format!("{}/ssmm/manifest", crate::config::prefix_root())
}

/// アプリ別マニフェストの SSM パラメータ名（<root>/ssmm/manifests/<app>）。値は JSON 配列:
/// ["<full parameter name>", ...]
pub fn app_manifest_param_name(app: &str) -> String {
    format!("{}/ssmm/manifests/{}", crate::config::prefix_root(), app)
}

/// アプリ別マニフェスト（JSON 配列）を検証して返す。
fn validate_dedup_manifest_paths(paths: Vec<String>, prefix: &str) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::with_capacity(paths.len());
    for path in paths {
        validate_manifest_path(&path, prefix)?;
        out.push(path);
    }
    out.sort();
    out.dedup();
    Ok(out)
}

pub fn manifest_paths_from_app_manifest(
    content: &str,
    param_name: &str,
    prefix: &str,
) -> Result<Vec<String>> {
    let paths: Vec<String> = serde_json::from_str(content)
        .with_context(|| format!("parse ssmm app manifest JSON ({})", param_name))?;
    validate_dedup_manifest_paths(paths, prefix)
}

fn manifest_string_value(
    param: &aws_sdk_ssm::types::Parameter,
    param_name: &str,
) -> Result<String> {
    if matches!(param.r#type(), Some(&ParameterType::SecureString)) {
        bail!(
            "manifest parameter {} must be String (not SecureString)",
            param_name
        );
    }
    Ok(param.value().unwrap_or_default().to_string())
}

/// アプリ別マニフェストを読み、無いアプリだけ旧集約マニフェストへフォールバックする。
/// ParameterNotFound（GetParameters で未返却）のときだけフォールバックし、
/// JSON 不正・SecureString・権限エラー等は fail させる。
async fn resolve_manifest_overlay(
    client: &Client,
    apps: &[String],
    strict: bool,
) -> Result<Vec<String>> {
    let app_results = futures::future::try_join_all(apps.iter().map(|app| {
        let name = app_manifest_param_name(app);
        async move {
            let param = get_parameter_optional(client, &name).await?;
            Ok::<_, anyhow::Error>((app.clone(), name, param))
        }
    }))
    .await?;

    let mut out: Vec<String> = Vec::new();
    let mut missing_apps: Vec<String> = Vec::new();
    for (app, name, param) in app_results {
        match param {
            Some(p) => {
                let content = manifest_string_value(&p, &name)?;
                out.extend(manifest_paths_from_app_manifest(
                    &content,
                    &name,
                    prefix_root(),
                )?);
            }
            None => missing_apps.push(app),
        }
    }

    if !missing_apps.is_empty() {
        let legacy_name = manifest_param_name();
        match get_parameter_optional(client, &legacy_name).await? {
            Some(param) => {
                let content = manifest_string_value(&param, &legacy_name)?;
                out.extend(manifest_paths_for_apps(
                    &content,
                    &missing_apps,
                    prefix_root(),
                )?);
            }
            None => {
                let missing_names: Vec<String> = missing_apps
                    .iter()
                    .map(|a| app_manifest_param_name(a))
                    .collect();
                if strict {
                    bail!(
                        "no manifest found for app(s) {} (checked {} and legacy {}; run manifest deployment or pass --no-manifest)",
                        missing_apps.join(", "),
                        missing_names.join(", "),
                        legacy_name
                    );
                }
                eprintln!(
                    "{} no manifest found for app(s) {} (checked {} and legacy {}; overlay manifest not applied; use --no-manifest to silence)",
                    "warning:".yellow().bold(),
                    missing_apps.join(", "),
                    missing_names.join(", "),
                    legacy_name
                );
            }
        }
    }
    Ok(out)
}

const FORBIDDEN_ENV_KEYS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "PATH",
    "BASH_ENV",
    "ENV",
    "PYTHONPATH",
    "NODE_OPTIONS",
    "RUBYOPT",
    "PERL5OPT",
    "GCONV_PATH",
];

/// マニフェストに書かれたパラメータ名を検証する。
/// `<prefix>/<namespace>/<key>` の形のみ許可し、危険な env キーを拒否する。
pub fn validate_manifest_path(path: &str, prefix: &str) -> Result<()> {
    let root = prefix.trim_end_matches('/');
    let rest = path
        .strip_prefix(&format!("{root}/"))
        .ok_or_else(|| anyhow!("manifest parameter {} is outside prefix {}", path, root))?;
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() != 2 || parts.iter().any(|s| s.is_empty()) {
        bail!(
            "manifest parameter {} must have shape <prefix>/<namespace>/<key>",
            path
        );
    }
    let key = ssm_name_to_env_key_from_root(path, root);
    if key.is_empty() || FORBIDDEN_ENV_KEYS.contains(&key.as_str()) {
        bail!(
            "manifest parameter {} maps to forbidden environment variable {}",
            path,
            key
        );
    }
    Ok(())
}

/// マニフェストから指定アプリ分のパラメータ名を集める（検証・重複除去つき）。
pub fn manifest_paths_for_apps(
    content: &str,
    apps: &[String],
    prefix: &str,
) -> Result<Vec<String>> {
    #[derive(serde::Deserialize)]
    struct Manifest {
        apps: BTreeMap<String, Vec<String>>,
    }
    let manifest: Manifest =
        serde_json::from_str(content).context("parse ssmm manifest JSON (<root>/ssmm/manifest)")?;
    let mut paths: Vec<String> = Vec::new();
    for app in apps {
        if let Some(entries) = manifest.apps.get(app) {
            paths.extend(entries.iter().cloned());
        }
    }
    validate_dedup_manifest_paths(paths, prefix)
}

/// overlay (tag/manifest) 内の env key 衝突と shared との衝突を検出する。
/// overlay_pairs は環境キーが決定的になるようパラメータ名順で渡す。
fn overlay_conflicts(
    shared_keys: &HashSet<String>,
    overlay_pairs: &[(String, String)],
) -> (Vec<String>, Vec<String>) {
    let mut shared_overridden: Vec<String> = Vec::new();
    let mut owners: BTreeMap<&str, &str> = BTreeMap::new();
    let mut overlay_overridden: Vec<String> = Vec::new();
    for (name, key) in overlay_pairs {
        if shared_keys.contains(key) {
            shared_overridden.push(key.clone());
        }
        if let Some(prev) = owners.get(key.as_str()) {
            overlay_overridden.push(format!("{} ({} <- {})", key, prev, name));
        }
        owners.insert(key.as_str(), name.as_str());
    }
    shared_overridden.sort();
    shared_overridden.dedup();
    (shared_overridden, overlay_overridden)
}

/// Normalize `--allow-override` values (repeatable or comma-separated, case-insensitive).
pub fn parse_allow_overrides(raw: &[String]) -> HashSet<String> {
    raw.iter()
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn conflict_key(entry: &str) -> &str {
    entry.split([' ', '(']).next().unwrap_or(entry)
}

pub fn read_env_file(path: &Path) -> Result<Vec<(String, String)>> {
    let content =
        std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let mut out = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Tolerate a leading `export ` (common in shell env files).
        let line = line
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(line);
        if let Some((k, v)) = line.split_once('=') {
            out.push((k.trim().to_string(), parse_env_value(v.trim())));
        }
    }
    Ok(out)
}

fn parse_env_value(v: &str) -> String {
    let v = v.trim();
    if let Some(rest) = v.strip_prefix('"') {
        let mut out = String::with_capacity(rest.len());
        let mut chars = rest.chars();
        let mut closed = false;
        while let Some(c) = chars.next() {
            match c {
                '"' => {
                    closed = true;
                    break;
                }
                '\\' => match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        // Unknown escape: keep the backslash verbatim.
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                },
                other => out.push(other),
            }
        }
        if closed {
            // Anything after the closing quote (`# comment`) is ignored.
            return out;
        }
    }
    if let Some(rest) = v.strip_prefix('\'')
        && let Some(end) = rest.find('\'')
    {
        // Anything after the closing quote (`# comment`) is ignored.
        return rest[..end].to_string();
    }
    // Unquoted: drop an inline comment introduced by '#' at the start or
    // after whitespace.
    let mut end = v.len();
    let mut prev_ws = true;
    for (i, ch) in v.char_indices() {
        if ch == '#' && prev_ws {
            end = i;
            break;
        }
        prev_ws = ch.is_whitespace();
    }
    v[..end].trim_end().to_string()
}

/// Validate an environment/SSM key. Keys are used both as env var names and
/// as the SSM parameter tail (`KEY` -> `key`), so only ASCII letters, digits,
/// `_`, `-` and `.` are accepted.
pub fn validate_env_key(key: &str) -> Result<()> {
    if key.is_empty() {
        bail!("empty KEY");
    }
    if !key
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        bail!(
            "invalid KEY {:?}: only ASCII letters, digits, '_', '-' and '.' are allowed",
            key
        );
    }
    Ok(())
}

/// Trim keys, validate them, and collapse duplicate keys (last value wins,
/// keeping the first occurrence's position in the output). Duplicates are
/// detected by the resulting SSM parameter tail (`FOO_BAR` / `foo-bar` both
/// map to `foo-bar`), so concurrent writes can never race on one name. The
/// kept tuple uses the last occurrence's spelling; `--secure` /
/// `--plain-key` also match by tail, so either spelling selects the same type.
/// A duplicate emits a warning naming the key (never the value).
pub fn normalize_kvs(kvs: &[(String, String)]) -> Result<Vec<(String, String)>> {
    let mut out: Vec<(String, String)> = Vec::with_capacity(kvs.len());
    for (raw_key, value) in kvs {
        let key = raw_key.trim();
        validate_env_key(key)?;
        let tail = env_key_to_ssm_tail(key);
        if let Some(existing) = out.iter_mut().find(|(k, _)| env_key_to_ssm_tail(k) == tail) {
            eprintln!("  warning: duplicate key {} (keeping the last value)", key);
            *existing = (key.to_string(), value.clone());
        } else {
            out.push((key.to_string(), value.clone()));
        }
    }
    Ok(out)
}

/// Normalize keys and drop empty values in that order, so a trailing `KEY=`
/// overrides an earlier non-empty value. Returns the kept pairs and the keys
/// skipped for having an empty value.
pub type NormalizedKvs = (Vec<(String, String)>, Vec<String>);

pub fn normalize_non_empty_kvs(kvs: &[(String, String)]) -> Result<NormalizedKvs> {
    let mut out = normalize_kvs(kvs)?;
    let mut skipped = Vec::new();
    out.retain(|(k, v)| {
        if v.is_empty() {
            skipped.push(k.clone());
            false
        } else {
            true
        }
    });
    Ok((out, skipped))
}

pub fn parse_kv_pairs(pairs: &[String]) -> Result<Vec<(String, String)>> {
    pairs
        .iter()
        .map(|p| {
            p.split_once('=')
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .ok_or_else(|| anyhow!("invalid KEY=VALUE: {}", p))
        })
        .collect()
}

pub fn parse_tags(raw: &[String]) -> Result<Vec<(String, String)>> {
    raw.iter()
        .map(|s| {
            s.split_once('=')
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                .ok_or_else(|| anyhow!("invalid tag (need KEY=VALUE): {}", s))
        })
        .collect()
}

/// exec 用に、app + shared + tag overlay を畳み込んだ環境マップ。
pub struct MergedEnv {
    pub map: BTreeMap<String, String>,
    /// 各 app の (name, fetched_count) を指定順で保持。単一 app 時は len=1。
    pub app_params_counts: Vec<(String, usize)>,
    pub shared_params_count: usize,
    pub overlay_params_count: usize,
}

impl MergedEnv {
    /// ログ用フォーマット: 単一なら `app=5`、複数なら `apps=common:17,soumu:3`
    pub fn apps_label(&self) -> String {
        match self.app_params_counts.as_slice() {
            [] => "app=0".to_string(),
            [(_, n)] => format!("app={}", n),
            many => {
                let parts: Vec<String> = many.iter().map(|(n, c)| format!("{}:{}", n, c)).collect();
                format!("apps={}", parts.join(","))
            }
        }
    }
}

/// 優先度 apps[N..0] > include-tag > shared で SSM を畳み込み、env key → value に正規化。
/// 同じ key が複数 app にある場合は、引数順の後ろ側 (apps[N]) が勝つ (last wins)。
/// `strict=true` のとき layer 間衝突があれば bail、false のときは stderr 警告のみ。
pub async fn build_env_map(
    client: &Client,
    apps: &[String],
    no_shared: bool,
    no_manifest: bool,
    include_tags: &[(String, String)],
    strict: bool,
    allow_overrides: &HashSet<String>,
) -> Result<MergedEnv> {
    if apps.is_empty() {
        bail!("build_env_map called with empty apps (internal error)");
    }

    // shared overlay は「app=shared を明示指定した」ケースでのみ抑制
    let want_shared = !no_shared && !apps.iter().any(|a| a == "shared");

    let app_prefixes: Vec<String> = apps.iter().map(|a| app_prefix(a)).collect();

    // 各 app の fetch + shared + tag_names を並列化 (hot path)
    let app_fetches = futures::future::try_join_all(
        app_prefixes
            .iter()
            .map(|p| get_parameters_by_path(client, p)),
    );
    let (apps_params, shared_params, tag_names, manifest_overlay) = tokio::try_join!(
        app_fetches,
        async {
            if want_shared {
                get_parameters_by_path(client, shared_prefix()).await
            } else {
                Ok(Vec::new())
            }
        },
        async {
            if include_tags.is_empty() {
                Ok(Vec::new())
            } else {
                names_filtered_by_tags(client, include_tags, Some(prefix_root())).await
            }
        },
        async {
            if no_manifest {
                Ok(Vec::new())
            } else {
                resolve_manifest_overlay(client, apps, strict).await
            }
        }
    )?;

    // tag 由来とマニフェスト由来のオーバーレイパラメータをまとめる
    let mut overlay_names: Vec<String> = tag_names;
    overlay_names.extend(manifest_overlay);
    overlay_names.sort();
    overlay_names.dedup();

    // overlay_names から app/shared と重複する name を除いた残りを取得
    let already: HashSet<&str> = apps_params
        .iter()
        .flatten()
        .chain(shared_params.iter())
        .filter_map(|p| p.name())
        .collect();
    let tag_param_names: Vec<String> = overlay_names
        .into_iter()
        .filter(|n| !already.contains(n.as_str()))
        .collect();
    let mut tag_params = get_parameters_by_names(client, &tag_param_names).await?;
    tag_params.sort_by(|a, b| a.name().cmp(&b.name()));

    let label = if strict {
        "error:".red().bold()
    } else {
        "warning:".yellow().bold()
    };
    let mut total_conflicts = 0usize;
    let mut total_missing = 0usize;
    let found_names: HashSet<&str> = tag_params.iter().filter_map(|p| p.name()).collect();
    let missing_names: Vec<&str> = tag_param_names
        .iter()
        .filter(|n| !found_names.contains(n.as_str()))
        .map(String::as_str)
        .collect();
    if !missing_names.is_empty() {
        total_missing += missing_names.len();
        eprintln!(
            "{} {} overlay parameter(s) not found: {}",
            label,
            missing_names.len(),
            missing_names.join(", ")
        );
    }

    let all_apps_empty = apps_params.iter().all(|p| p.is_empty());
    if all_apps_empty && shared_params.is_empty() && tag_params.is_empty() {
        bail!(
            "no parameters found (apps={:?}, shared={}, manifest={}, include-tags={:?})",
            apps,
            want_shared,
            !no_manifest,
            include_tags
        );
    }

    // ingest 順: shared → tag → apps[0] → apps[1] → ... → apps[N-1]
    // (後勝ち。同一 key は後で insert したレイヤで上書きされる)
    let mut merged: BTreeMap<String, String> = BTreeMap::new();
    let mut shared_keys: HashSet<String> = HashSet::new();
    let mut tag_keys: HashSet<String> = HashSet::new();
    // 各 app が投入した key の集合 (conflict 検出用)
    let mut per_app_keys: Vec<(String, HashSet<String>)> = Vec::with_capacity(apps.len());

    for p in &shared_params {
        let key = ssm_name_to_env_key(p.name().unwrap_or_default(), shared_prefix());
        let value = p.value().unwrap_or_default().to_string();
        shared_keys.insert(key.clone());
        merged.insert(key, value);
    }
    let overlay_pairs: Vec<(String, String)> = tag_params
        .iter()
        .map(|p| {
            let name = p.name().unwrap_or_default().to_string();
            let key = ssm_name_to_env_key_from_root(&name, prefix_root());
            (name, key)
        })
        .collect();
    let (mut shared_by_overlay, mut overlay_overridden) =
        overlay_conflicts(&shared_keys, &overlay_pairs);
    for p in &tag_params {
        let key = ssm_name_to_env_key_from_root(p.name().unwrap_or_default(), prefix_root());
        let value = p.value().unwrap_or_default().to_string();
        tag_keys.insert(key.clone());
        merged.insert(key, value);
    }
    for (i, params) in apps_params.iter().enumerate() {
        let prefix = &app_prefixes[i];
        let mut this_app_keys: HashSet<String> = HashSet::new();
        for p in params {
            let key = ssm_name_to_env_key(p.name().unwrap_or_default(), prefix);
            let value = p.value().unwrap_or_default().to_string();
            this_app_keys.insert(key.clone());
            merged.insert(key, value);
        }
        per_app_keys.push((apps[i].clone(), this_app_keys));
    }

    // conflict 検出: shared/tag が後続 app に上書きされたか、app[i] が app[j>i] に上書きされたか
    let union_app_keys: HashSet<&String> =
        per_app_keys.iter().flat_map(|(_, s)| s.iter()).collect();

    let mut shared_by_app: Vec<&String> = union_app_keys
        .iter()
        .filter(|k| shared_keys.contains(k.as_str()))
        .copied()
        .collect();
    let mut tag_by_app: Vec<&String> = union_app_keys
        .iter()
        .filter(|k| tag_keys.contains(k.as_str()) && !shared_keys.contains(k.as_str()))
        .copied()
        .collect();

    // app 同士の上書き: apps[j] (j>i) が apps[i] の key を持っていたら conflict
    // 報告形式: "key (app_a -> app_b)"
    let mut inter_app_conflicts: Vec<String> = Vec::new();
    for i in 0..per_app_keys.len() {
        for j in (i + 1)..per_app_keys.len() {
            let (ni, si) = &per_app_keys[i];
            let (nj, sj) = &per_app_keys[j];
            let mut shared: Vec<&String> = si.intersection(sj).collect();
            shared.sort();
            for k in shared {
                inter_app_conflicts.push(format!("{} ({} <- {})", k, ni, nj));
            }
        }
    }

    if !allow_overrides.is_empty() {
        let allowed = |key: &str| allow_overrides.contains(key);
        shared_by_overlay.retain(|k| !allowed(k));
        overlay_overridden.retain(|e| !allowed(conflict_key(e)));
        shared_by_app.retain(|k| !allowed(k.as_str()));
        tag_by_app.retain(|k| !allowed(k.as_str()));
        inter_app_conflicts.retain(|e| !allowed(conflict_key(e)));
    }

    if !shared_by_overlay.is_empty() {
        total_conflicts += shared_by_overlay.len();
        eprintln!(
            "{} {} shared key(s) overridden by overlay: {}",
            label,
            shared_by_overlay.len(),
            shared_by_overlay.join(", ")
        );
    }
    if !overlay_overridden.is_empty() {
        total_conflicts += overlay_overridden.len();
        eprintln!(
            "{} {} overlay key(s) overridden by another overlay: {}",
            label,
            overlay_overridden.len(),
            overlay_overridden.join(", ")
        );
    }
    if !shared_by_app.is_empty() {
        let mut names: Vec<&str> = shared_by_app.iter().map(|s| s.as_str()).collect();
        names.sort();
        names.dedup();
        total_conflicts += names.len();
        eprintln!(
            "{} {} shared key(s) overridden by app: {}",
            label,
            names.len(),
            names.join(", ")
        );
    }
    if !tag_by_app.is_empty() {
        let mut names: Vec<&str> = tag_by_app.iter().map(|s| s.as_str()).collect();
        names.sort();
        names.dedup();
        total_conflicts += names.len();
        eprintln!(
            "{} {} tag key(s) overridden by app: {}",
            label,
            names.len(),
            names.join(", ")
        );
    }
    if !inter_app_conflicts.is_empty() {
        total_conflicts += inter_app_conflicts.len();
        eprintln!(
            "{} {} app key(s) overridden by later --app: {}",
            label,
            inter_app_conflicts.len(),
            inter_app_conflicts.join(", ")
        );
    }

    if strict && total_conflicts > 0 {
        bail!("aborted by --strict due to {} conflict(s)", total_conflicts);
    }
    if strict && total_missing > 0 {
        bail!(
            "aborted by --strict due to {} missing overlay parameter(s)",
            total_missing
        );
    }

    let app_params_counts = apps
        .iter()
        .zip(apps_params.iter())
        .map(|(name, ps)| (name.clone(), ps.len()))
        .collect();

    Ok(MergedEnv {
        map: merged,
        app_params_counts,
        shared_params_count: shared_params.len(),
        overlay_params_count: tag_params.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as IoWrite;
    use tempfile::NamedTempFile;

    #[test]
    fn manifest_paths_selects_apps_and_dedups() {
        let content =
            r#"{"apps":{"a":["/myteam/x/k1","/myteam/x/k2"],"b":["/myteam/x/k2","/myteam/y/k3"]}}"#;
        let apps = vec!["a".to_string(), "b".to_string()];
        let paths = manifest_paths_for_apps(content, &apps, "/myteam").unwrap();
        assert_eq!(
            paths,
            vec![
                "/myteam/x/k1".to_string(),
                "/myteam/x/k2".to_string(),
                "/myteam/y/k3".to_string(),
            ]
        );
    }

    #[test]
    fn manifest_paths_allows_shared_namespace_entry() {
        let content = r#"{"apps":{"a":["/myteam/shared/k1"]}}"#;
        let paths = manifest_paths_for_apps(content, &["a".to_string()], "/myteam").unwrap();
        assert_eq!(paths, vec!["/myteam/shared/k1".to_string()]);
    }

    #[test]
    fn manifest_paths_unknown_app_is_empty() {
        let content = r#"{"apps":{"a":["/myteam/x/k1"]}}"#;
        let apps = vec!["missing".to_string()];
        assert!(
            manifest_paths_for_apps(content, &apps, "/myteam")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn manifest_paths_rejects_invalid_json() {
        let err = manifest_paths_for_apps("not json", &["a".to_string()], "/myteam").unwrap_err();
        assert!(err.to_string().contains("parse ssmm manifest"));
    }

    #[test]
    fn manifest_paths_rejects_missing_apps_field() {
        let err = manifest_paths_for_apps(r#"{}"#, &["a".to_string()], "/myteam").unwrap_err();
        assert!(err.to_string().contains("parse ssmm manifest"));
    }

    #[test]
    fn manifest_paths_rejects_outside_prefix_and_bad_shape() {
        for content in [
            r#"{"apps":{"a":["/other/x/k1"]}}"#,
            r#"{"apps":{"a":["/myteam/onlykey"]}}"#,
            r#"{"apps":{"a":["/myteam/x/y/z"]}}"#,
            r#"{"apps":{"a":["/myteam/x/ld-preload"]}}"#,
        ] {
            let err = manifest_paths_for_apps(content, &["a".to_string()], "/myteam").unwrap_err();
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    fn parse_allow_overrides_uppercases_and_splits() {
        let parsed = parse_allow_overrides(&[
            "slack_bot_token, hub_db_url".to_string(),
            "MASTER_DB_API_KEY_SHOPS".to_string(),
            " ".to_string(),
        ]);
        assert_eq!(
            parsed,
            ["HUB_DB_URL", "MASTER_DB_API_KEY_SHOPS", "SLACK_BOT_TOKEN"]
                .into_iter()
                .map(String::from)
                .collect()
        );
    }

    #[test]
    fn conflict_key_extracts_key_before_detail() {
        assert_eq!(conflict_key("HUB_DB_URL (a <- b)"), "HUB_DB_URL");
        assert_eq!(conflict_key("SLACK_BOT_TOKEN"), "SLACK_BOT_TOKEN");
    }

    #[test]
    fn app_manifest_paths_parses_and_dedups() {
        let content = r#"["/myteam/x/k2","/myteam/x/k1","/myteam/x/k2"]"#;
        let paths =
            manifest_paths_from_app_manifest(content, "/myteam/ssmm/manifests/a", "/myteam")
                .unwrap();
        assert_eq!(
            paths,
            vec!["/myteam/x/k1".to_string(), "/myteam/x/k2".to_string()]
        );
    }

    #[test]
    fn app_manifest_paths_allows_shared_namespace_entry() {
        let content = r#"["/myteam/shared/k1"]"#;
        let paths =
            manifest_paths_from_app_manifest(content, "/myteam/ssmm/manifests/a", "/myteam")
                .unwrap();
        assert_eq!(paths, vec!["/myteam/shared/k1".to_string()]);
    }

    #[test]
    fn app_manifest_paths_accepts_empty_array() {
        let paths =
            manifest_paths_from_app_manifest("[]", "/myteam/ssmm/manifests/a", "/myteam").unwrap();
        assert!(paths.is_empty());
    }

    #[test]
    fn app_manifest_paths_rejects_invalid_json_and_entries() {
        for content in [
            "not json",
            r#"{"apps":{}}"#,
            r#"["/other/x/k1"]"#,
            r#"["/myteam/onlykey"]"#,
            r#"["/myteam/x/ld-preload"]"#,
        ] {
            let err =
                manifest_paths_from_app_manifest(content, "/myteam/ssmm/manifests/a", "/myteam")
                    .unwrap_err();
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    fn overlay_conflicts_detects_shared_and_overlay_collisions() {
        let shared_keys: HashSet<String> = ["FOO".to_string()].into_iter().collect();
        let pairs = vec![
            ("/myteam/a/foo".to_string(), "FOO".to_string()),
            ("/myteam/a/bar".to_string(), "BAR".to_string()),
            ("/myteam/b/bar".to_string(), "BAR".to_string()),
        ];
        let (shared, overlay) = overlay_conflicts(&shared_keys, &pairs);
        assert_eq!(shared, vec!["FOO".to_string()]);
        assert_eq!(overlay.len(), 1);
        assert!(overlay[0].contains("/myteam/a/bar"));
        assert!(overlay[0].contains("/myteam/b/bar"));
    }

    #[test]
    fn parse_tags_basic() {
        let tags = parse_tags(&["env=prod".to_string(), "owner=backend".to_string()]).unwrap();
        assert_eq!(
            tags,
            vec![
                ("env".to_string(), "prod".to_string()),
                ("owner".to_string(), "backend".to_string()),
            ]
        );
    }

    #[test]
    fn parse_tags_trims_whitespace() {
        let tags = parse_tags(&["  env = prod  ".to_string()]).unwrap();
        assert_eq!(tags, vec![("env".to_string(), "prod".to_string())]);
    }

    #[test]
    fn parse_tags_rejects_missing_equals() {
        let err = parse_tags(&["no-equals".to_string()]).unwrap_err();
        assert!(err.to_string().contains("invalid tag"));
    }

    #[test]
    fn normalize_kvs_dedupes_last_wins_and_trims_keys() {
        let kvs = vec![
            ("A".to_string(), "1".to_string()),
            (" B ".to_string(), "2".to_string()),
            ("A".to_string(), "3".to_string()),
        ];
        let normalized = normalize_kvs(&kvs).unwrap();
        assert_eq!(
            normalized,
            vec![
                ("A".to_string(), "3".to_string()),
                ("B".to_string(), "2".to_string()),
            ]
        );
    }

    #[test]
    fn normalize_kvs_rejects_invalid_keys() {
        for key in ["", "BAD KEY", "BAD/KEY", "BAD=KEY", "BAD\nKEY"] {
            let kvs = vec![(key.to_string(), "v".to_string())];
            assert!(normalize_kvs(&kvs).is_err(), "key {key:?} should fail");
        }
    }

    #[test]
    fn normalize_kvs_accepts_valid_key_shapes() {
        let kvs = vec![
            ("APPLICATION_ID".to_string(), "1".to_string()),
            ("A1".to_string(), "2".to_string()),
            ("foo.bar".to_string(), "3".to_string()),
            ("foo-bar".to_string(), "4".to_string()),
        ];
        let normalized = normalize_kvs(&kvs).unwrap();
        assert_eq!(normalized.len(), 4);
    }

    #[test]
    fn normalize_kvs_dedupes_keys_with_same_ssm_tail() {
        let kvs = vec![
            ("FOO_BAR".to_string(), "1".to_string()),
            ("foo_bar".to_string(), "2".to_string()),
            ("FOO-BAR".to_string(), "3".to_string()),
        ];
        let normalized = normalize_kvs(&kvs).unwrap();
        assert_eq!(normalized, vec![("FOO-BAR".to_string(), "3".to_string())]);
    }

    #[test]
    fn parse_kv_pairs_basic() {
        let pairs = parse_kv_pairs(&["A=1".to_string(), "B=2".to_string()]).unwrap();
        assert_eq!(
            pairs,
            vec![
                ("A".to_string(), "1".to_string()),
                ("B".to_string(), "2".to_string()),
            ]
        );
    }

    #[test]
    fn parse_kv_pairs_value_with_equals_sign() {
        // split_once: 最初の '=' までで分割。値内の '=' は保持
        let pairs = parse_kv_pairs(&["URL=https://a.com?x=y".to_string()]).unwrap();
        assert_eq!(
            pairs,
            vec![("URL".to_string(), "https://a.com?x=y".to_string())]
        );
    }

    #[test]
    fn parse_kv_pairs_rejects_bare_key() {
        let err = parse_kv_pairs(&["JUST_KEY".to_string()]).unwrap_err();
        assert!(err.to_string().contains("invalid KEY=VALUE"));
    }

    #[test]
    fn apps_label_single() {
        let me = MergedEnv {
            map: BTreeMap::new(),
            app_params_counts: vec![("myapp".to_string(), 5)],
            shared_params_count: 0,
            overlay_params_count: 0,
        };
        assert_eq!(me.apps_label(), "app=5");
    }

    #[test]
    fn apps_label_multiple() {
        let me = MergedEnv {
            map: BTreeMap::new(),
            app_params_counts: vec![
                ("knowledge-bot-common".to_string(), 17),
                ("knowledge-bot-soumu".to_string(), 3),
            ],
            shared_params_count: 0,
            overlay_params_count: 0,
        };
        assert_eq!(
            me.apps_label(),
            "apps=knowledge-bot-common:17,knowledge-bot-soumu:3"
        );
    }

    #[test]
    fn apps_label_empty() {
        let me = MergedEnv {
            map: BTreeMap::new(),
            app_params_counts: vec![],
            shared_params_count: 0,
            overlay_params_count: 0,
        };
        assert_eq!(me.apps_label(), "app=0");
    }

    #[test]
    fn read_env_file_handles_export_comments_and_escapes() {
        let mut f = NamedTempFile::new().unwrap();
        writeln!(f, "export EXPORTED=yes").unwrap();
        writeln!(f, "INLINE=value # trailing comment").unwrap();
        writeln!(f, "HASHED=\"a # b\"").unwrap();
        writeln!(f, "ESCAPED=\"line1\\nline2\"").unwrap();
        writeln!(f, "SINGLE='literal # text'").unwrap();
        writeln!(f, "QUOTED_COMMENT=\"secret\" # note").unwrap();
        writeln!(f, "QUOTED_HASH=\"a\" # \"b\"").unwrap();
        writeln!(f, "SINGLE_COMMENT='s # x' # note").unwrap();
        writeln!(f, "EMPTY= # comment only").unwrap();
        writeln!(f, "UNKNOWN_ESCAPE=\"a\\db\"").unwrap();
        let result = read_env_file(f.path()).unwrap();
        assert_eq!(
            result,
            vec![
                ("EXPORTED".to_string(), "yes".to_string()),
                ("INLINE".to_string(), "value".to_string()),
                ("HASHED".to_string(), "a # b".to_string()),
                ("ESCAPED".to_string(), "line1\nline2".to_string()),
                ("SINGLE".to_string(), "literal # text".to_string()),
                ("QUOTED_COMMENT".to_string(), "secret".to_string()),
                ("QUOTED_HASH".to_string(), "a".to_string()),
                ("SINGLE_COMMENT".to_string(), "s # x".to_string()),
                ("EMPTY".to_string(), String::new()),
                ("UNKNOWN_ESCAPE".to_string(), "a\\db".to_string()),
            ]
        );
    }

    #[test]
    fn read_env_file_handles_comments_blanks_quotes() {
        let mut f = NamedTempFile::new().unwrap();
        writeln!(f, "# this is a comment").unwrap();
        writeln!(f).unwrap();
        writeln!(f, "KEY1=value1").unwrap();
        writeln!(f, "KEY2=\"quoted\"").unwrap();
        writeln!(f, "KEY3='single'").unwrap();
        writeln!(f, "  KEY4 = trimmed  ").unwrap();
        let result = read_env_file(f.path()).unwrap();
        assert_eq!(
            result,
            vec![
                ("KEY1".to_string(), "value1".to_string()),
                ("KEY2".to_string(), "quoted".to_string()),
                ("KEY3".to_string(), "single".to_string()),
                ("KEY4".to_string(), "trimmed".to_string()),
            ]
        );
    }

    #[test]
    fn normalize_non_empty_kvs_drops_trailing_empty_after_dedupe() {
        let kvs = vec![
            ("A".to_string(), "1".to_string()),
            ("A".to_string(), String::new()),
            ("B".to_string(), "2".to_string()),
        ];
        let (kept, skipped) = normalize_non_empty_kvs(&kvs).unwrap();
        assert_eq!(kept, vec![("B".to_string(), "2".to_string())]);
        assert_eq!(skipped, vec!["A".to_string()]);
    }

    #[test]
    fn normalize_kvs_dedupes_by_ssm_tail_last_wins() {
        let kvs = vec![
            ("FOO_BAR".to_string(), "first".to_string()),
            ("FOO_BAR".to_string(), "second".to_string()),
        ];
        let out = normalize_kvs(&kvs).unwrap();
        assert_eq!(out, vec![("FOO_BAR".to_string(), "second".to_string())]);
    }
}
