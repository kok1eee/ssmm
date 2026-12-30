use anyhow::{Context, Result, anyhow, bail};
use colored::Colorize;
use std::path::PathBuf;

use crate::cli::{DropInOptions, MigrateToExecArgs};
use crate::config::prefix_root;
use crate::systemd::{SystemdScope, build_drop_in};

/// Everything needed to show or write an exec-mode drop-in.
pub(crate) struct ResolvedDropIn {
    pub scope: SystemdScope,
    pub drop_in_dir: PathBuf,
    pub drop_in_path: PathBuf,
    pub content: String,
    pub revert_cmd: String,
}

/// Resolve the drop-in arguments shared by `migrate-to-exec` and `onboard`.
pub(crate) fn resolve_drop_in(opts: &DropInOptions) -> Result<ResolvedDropIn> {
    let scope = if opts.system {
        SystemdScope::System
    } else {
        SystemdScope::User
    };

    let ssmm_bin = opts
        .ssmm_bin
        .clone()
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".cargo/bin/ssmm"))
        })
        .ok_or_else(|| anyhow!("cannot resolve default ssmm bin path (HOME unset)"))?;
    if !ssmm_bin.is_absolute() {
        bail!("--ssmm-bin must be an absolute path: {:?}", ssmm_bin);
    }

    let drop_in_dir = scope.drop_in_dir(&opts.unit)?;
    let drop_in_path = drop_in_dir.join("exec-mode.conf");

    let working_dir = if opts.cwd_app {
        Some(std::env::current_dir().context("resolve current_dir for --cwd-app")?)
    } else {
        None
    };

    let content = build_drop_in(
        &opts.app,
        &opts.exec_cmd,
        &opts.keep_env_files,
        &opts.pre_execs,
        &ssmm_bin,
        prefix_root(),
        working_dir.as_deref(),
    )?;
    let revert_cmd = format!(
        "rm {} && systemctl {} daemon-reload",
        drop_in_path.display(),
        scope.as_cli_flag()
    );

    Ok(ResolvedDropIn {
        scope,
        drop_in_dir,
        drop_in_path,
        content,
        revert_cmd,
    })
}

/// Write the drop-in file and run `systemctl daemon-reload`.
pub(crate) fn apply_drop_in(resolved: &ResolvedDropIn) -> Result<()> {
    if resolved.drop_in_path.exists() {
        eprintln!(
            "  {} {} already exists; overwriting",
            "warning:".yellow().bold(),
            resolved.drop_in_path.display()
        );
    }

    std::fs::create_dir_all(&resolved.drop_in_dir)
        .with_context(|| format!("mkdir -p {}", resolved.drop_in_dir.display()))?;
    std::fs::write(&resolved.drop_in_path, &resolved.content)
        .with_context(|| format!("write {}", resolved.drop_in_path.display()))?;
    println!("  ✓ wrote {}", resolved.drop_in_path.display());

    let flag = resolved.scope.as_cli_flag();
    let status = std::process::Command::new("systemctl")
        .arg(flag)
        .arg("daemon-reload")
        .status()
        .context("spawn systemctl daemon-reload")?;
    if !status.success() {
        bail!("`systemctl {flag} daemon-reload` exited with {status}");
    }
    println!("  ✓ systemctl {flag} daemon-reload");
    Ok(())
}

pub fn cmd_migrate_to_exec(args: MigrateToExecArgs) -> Result<()> {
    let MigrateToExecArgs { drop_in } = args;
    let apply = drop_in.apply;
    let resolved = resolve_drop_in(&drop_in)?;

    if !apply {
        println!(
            "# dry-run: would write {}",
            resolved.drop_in_path.display().to_string().bold()
        );
        println!("# apply with: `ssmm migrate-to-exec ... --apply`  (writes file + daemon-reload)");
        println!("# revert with: {}", resolved.revert_cmd);
        println!();
        print!("{}", resolved.content);
        return Ok(());
    }

    apply_drop_in(&resolved)?;
    println!();
    println!("revert: {}", resolved.revert_cmd);
    Ok(())
}
