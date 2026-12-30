use anyhow::{Context, Result, bail};
use aws_sdk_ssm::Client;
use aws_sdk_ssm::types::{ParameterTier, ParameterType, ResourceTypeForTagging};
use colored::Colorize;
use std::collections::HashSet;

use crate::app::{app_prefix, ensure_mutable, resolve_app};
use crate::cli::{PutArgs, TypeOptions};
use crate::config::{advanced_tier, kms_key_id, write_concurrency};
use crate::env_map::{
    normalize_kvs, normalize_non_empty_kvs, parse_kv_pairs, parse_tags, read_env_file,
};
use crate::ssm::{build_param_name, build_plain_secure_sets, build_tags, resolve_type};
use crate::util::run_bounded;

/// Shared type/tag options resolved once for put/set/onboard.
pub struct TypeSelection {
    pub plain_all: bool,
    pub plain_set: HashSet<String>,
    pub secure_set: HashSet<String>,
    pub extra_tags: Vec<(String, String)>,
}

/// Parse shared TypeOptions and reject the reserved `app` tag.
pub fn resolve_type_selection(opts: TypeOptions) -> Result<TypeSelection> {
    let TypeOptions {
        plain_all,
        plain_keys,
        secure_keys,
        tags: raw_tags,
    } = opts;
    let (plain_set, secure_set) = build_plain_secure_sets(plain_keys, secure_keys)?;
    let extra_tags = parse_tags(&raw_tags)?;
    if extra_tags.iter().any(|(k, _)| k == "app") {
        bail!("`app` tag is reserved; do not pass --tag app=...");
    }
    Ok(TypeSelection {
        plain_all,
        plain_set,
        secure_set,
        extra_tags,
    })
}

/// Put a pre-parsed, pre-filtered batch of (key, value) pairs to SSM under
/// `/<prefix_root>/<app>/`. cmd_put is the CLI shim over this; cmd_onboard
/// calls it directly to avoid re-reading and re-filtering the .env file.
pub async fn put_kvs(
    client: &Client,
    kvs: &[(String, String)],
    app: &str,
    plain_all: bool,
    plain_set: &HashSet<String>,
    secure_set: &HashSet<String>,
    extra_tags: &[(String, String)],
) -> Result<()> {
    let prefix = app_prefix(app);
    // Collapse duplicate keys (last wins) and reject invalid keys before
    // issuing concurrent puts; otherwise two overwrites would race.
    let kvs = normalize_kvs(kvs)?;
    // Never write into the IaC-managed <prefix>/ssmm/* metadata namespace.
    for (k, _) in &kvs {
        ensure_mutable(&build_param_name(&prefix, k))?;
    }

    let app_tag_pair = vec![("app".to_string(), app.to_string())];
    let all_tags: Vec<(String, String)> = app_tag_pair
        .into_iter()
        .chain(extra_tags.iter().cloned())
        .collect();

    let futs = kvs.iter().map(|(k, v)| {
        let name = build_param_name(&prefix, k);
        let (ptype, reason) = resolve_type(k, plain_all, plain_set, secure_set);
        let tags = all_tags.clone();
        let value = v.clone();
        async move {
            let tag_objs = build_tags(&tags)?;
            let mut req = client
                .put_parameter()
                .name(&name)
                .value(&value)
                .r#type(ptype.clone())
                .overwrite(true);
            if advanced_tier() {
                req = req.tier(ParameterTier::Advanced);
            }
            if matches!(ptype, ParameterType::SecureString)
                && let Some(k) = kms_key_id()
            {
                req = req.key_id(k);
            }
            req.send()
                .await
                .with_context(|| format!("put-parameter {}", name))?;

            if let Err(e) = client
                .add_tags_to_resource()
                .resource_type(ResourceTypeForTagging::Parameter)
                .resource_id(&name)
                .set_tags(Some(tag_objs))
                .send()
                .await
            {
                eprintln!(
                    "  {} tag failed for {}: {}",
                    "warning:".yellow().bold(),
                    name,
                    e
                );
            }

            Ok::<_, anyhow::Error>((name, ptype, reason, value.len()))
        }
    });
    let results = run_bounded(futs, write_concurrency()).await?;

    let tag_note = if extra_tags.is_empty() {
        String::new()
    } else {
        format!(
            " +tags[{}]",
            extra_tags
                .iter()
                .map(|(k, v)| format!("{}={}", k, v))
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    for (name, ptype, reason, len) in results {
        let type_label = match ptype {
            ParameterType::SecureString => "SecureString".yellow(),
            _ => "String".green(),
        };
        println!(
            "  ✓ {} ({} [{}], len={}){}",
            name,
            type_label,
            reason.label().dimmed(),
            len,
            tag_note
        );
    }
    Ok(())
}

pub async fn cmd_put(client: &Client, args: PutArgs) -> Result<()> {
    let PutArgs {
        pairs,
        env,
        app,
        type_opts,
    } = args;
    let app = resolve_app(app)?;
    ensure_mutable(&app_prefix(&app))?;
    if env.is_some() && !pairs.is_empty() {
        bail!("pass either --env <file> or KEY=VALUE arguments, not both");
    }

    let raw_kvs: Vec<(String, String)> = if let Some(path) = env {
        read_env_file(&path)?
    } else if !pairs.is_empty() {
        parse_kv_pairs(&pairs)?
    } else {
        bail!("either --env <file> or KEY=VALUE arguments are required");
    };
    // Normalize (trim/validate/dedupe last-wins) before dropping empty values
    // so a trailing `KEY=` overrides an earlier non-empty value.
    let (kvs, skipped) = normalize_non_empty_kvs(&raw_kvs)?;
    for k in &skipped {
        eprintln!(
            "  {} empty value, skipped: {}",
            "warning:".yellow().bold(),
            k
        );
    }
    if !skipped.is_empty() {
        eprintln!("  ({} key(s) skipped due to empty value)", skipped.len());
    }
    if kvs.is_empty() {
        bail!("no key=value to put");
    }

    let selection = resolve_type_selection(type_opts)?;
    put_kvs(
        client,
        &kvs,
        &app,
        selection.plain_all,
        &selection.plain_set,
        &selection.secure_set,
        &selection.extra_tags,
    )
    .await
}
