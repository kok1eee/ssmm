use anyhow::{Result, anyhow};
use aws_sdk_ssm::Client;

use crate::app::resolve_apps;
use crate::cli::OverlayOptions;
use crate::env_map::{build_env_map, parse_allow_overrides, parse_tags};

pub async fn cmd_exec(
    client: &Client,
    overlay: OverlayOptions,
    cmd_and_args: Vec<String>,
) -> Result<()> {
    let OverlayOptions {
        apps,
        no_shared,
        no_manifest,
        include_tags: raw_include_tags,
        strict,
        allow_overrides,
    } = overlay;
    let apps = resolve_apps(apps)?;
    let include_tags = parse_tags(&raw_include_tags)?;
    let allow_overrides = parse_allow_overrides(&allow_overrides);
    let merged = build_env_map(
        client,
        &apps,
        no_shared,
        no_manifest,
        &include_tags,
        strict,
        &allow_overrides,
    )
    .await?;

    // clap の `required = true, num_args = 1..` で保証されるため、空なら設計バグ
    let (program, args) = cmd_and_args
        .split_first()
        .expect("clap enforces at least one CMD argument");

    eprintln!(
        "ssmm: exec {} with {} variables ({}, shared={}, overlay={})",
        program,
        merged.map.len(),
        merged.apps_label(),
        merged.shared_params_count,
        merged.overlay_params_count
    );

    use std::os::unix::process::CommandExt;
    // exec() 成功時は制御が戻らない (プロセス置換)。失敗時のみ io::Error が返る。
    // 値流出を避けるため、エラー整形は program 名のみ含める (env 値は絶対に出さない)
    let err = std::process::Command::new(program)
        .args(args)
        .envs(&merged.map)
        .exec();
    Err(anyhow!("exec {}: {}", program, err))
}
