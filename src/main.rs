mod app;
mod cli;
mod commands;
mod config;
mod env_map;
mod ssm;
mod systemd;
mod util;

use anyhow::{Result, anyhow};
use aws_sdk_ssm::Client;
use clap::Parser;

use crate::cli::{Cli, Command};
use crate::config::SSMM_ENV_VAR;

#[tokio::main]
async fn main() -> Result<()> {
    // stdout パイプ先が閉じても panic ではなく静かに終了させる (例: `ssmm list | head`)
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }

    let cli = Cli::parse();

    let prefix = cli
        .prefix
        .clone()
        .or_else(|| std::env::var(SSMM_ENV_VAR).ok())
        .ok_or_else(|| {
            anyhow!(
                "no prefix configured. Pass --prefix /<your-team> or set \
                 ${SSMM_ENV_VAR}=/<your-team>. Example: `export {}=/myteam`.",
                SSMM_ENV_VAR
            )
        })?;
    config::init(
        prefix,
        cli.write_concurrency,
        cli.read_concurrency,
        cli.advanced,
        cli.kms_key_id,
    )?;

    let config = aws_config::defaults(aws_config::BehaviorVersion::latest())
        .retry_config(aws_config::retry::RetryConfig::adaptive().with_max_attempts(10))
        .load()
        .await;
    let client = Client::new(&config);

    let result: Result<()> = match cli.command {
        Command::List {
            apps,
            all,
            keys_only,
            reveal,
            tags,
        } => commands::list::cmd_list(&client, apps, all, keys_only, reveal, tags).await,
        Command::Put(args) => commands::put::cmd_put(&client, args).await,
        Command::Set(args) => commands::set::cmd_set(&client, args).await,
        Command::Delete {
            target,
            app,
            yes,
            recursive,
        } => commands::delete::cmd_delete(&client, target, app, yes, recursive).await,
        Command::Show { key, app } => commands::show::cmd_show(&client, key, app).await,
        Command::Dirs => commands::dirs::cmd_dirs(&client).await,
        Command::Sync {
            apps,
            out,
            no_shared,
            no_manifest,
            include_tags,
            strict,
            allow_overrides,
        } => {
            commands::sync::cmd_sync(
                &client,
                apps,
                out,
                no_shared,
                no_manifest,
                include_tags,
                strict,
                &allow_overrides,
            )
            .await
        }
        Command::Exec {
            apps,
            no_shared,
            no_manifest,
            include_tags,
            strict,
            allow_overrides,
            cmd,
        } => {
            commands::exec::cmd_exec(
                &client,
                apps,
                no_shared,
                no_manifest,
                include_tags,
                strict,
                &allow_overrides,
                cmd,
            )
            .await
        }
        Command::MigrateToExec(args) => commands::migrate_to_exec::cmd_migrate_to_exec(args),
        Command::Migrate {
            old_prefix,
            new_prefix,
            delete_old,
            confirm,
        } => {
            commands::migrate::cmd_migrate(&client, old_prefix, new_prefix, delete_old, confirm)
                .await
        }
        Command::Check {
            duplicates,
            values,
            show_values,
        } => commands::check::cmd_check(&client, duplicates, values, show_values).await,
        Command::Tag { action } => commands::tag::cmd_tag(&client, action).await,
        Command::Onboard(args) => commands::onboard::cmd_onboard(&client, args).await,
    };

    result.map_err(add_aws_auth_hint)
}

const AWS_AUTH_HINT: &str = "AWS の認証が切れている可能性があります。`aws sso login` などで再ログインしてから再実行してください";

const AWS_AUTH_ERROR_PATTERNS: &[&str] = &[
    "session token not found or invalid",
    "unauthorizedexception",
    "expiredtoken",
    "the security token included in the request is expired",
    "invalidclienttokenid",
    "unrecognizedclientexception",
    "an error occurred while loading credentials",
    "failed to load credentials",
    "could not find credentials",
    "no credentials",
    "credentialserror",
    "sso session",
    "invalid_grant",
    "invalid grant",
];

fn is_aws_auth_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        let msg = cause.to_string().to_lowercase();
        AWS_AUTH_ERROR_PATTERNS
            .iter()
            .any(|pattern| msg.contains(pattern))
    })
}

fn add_aws_auth_hint(err: anyhow::Error) -> anyhow::Error {
    if is_aws_auth_error(&err) {
        err.context(AWS_AUTH_HINT)
    } else {
        err
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_unauthorized_session_token() {
        let err = anyhow!("Session token not found or invalid").context("UnauthorizedException");
        assert!(is_aws_auth_error(&err));
    }

    #[test]
    fn detects_credential_loading_failure() {
        let err =
            anyhow!("dispatch failure").context("an error occurred while loading credentials");
        assert!(is_aws_auth_error(&err));
    }

    #[test]
    fn detects_expired_and_sso_errors() {
        assert!(is_aws_auth_error(&anyhow!(
            "The security token included in the request is expired"
        )));
        assert!(is_aws_auth_error(&anyhow!("ExpiredTokenException")));
        assert!(is_aws_auth_error(&anyhow!("InvalidClientTokenId")));
        assert!(is_aws_auth_error(&anyhow!("UnrecognizedClientException")));
        assert!(is_aws_auth_error(&anyhow!("failed to load credentials")));
        assert!(is_aws_auth_error(&anyhow!("could not find credentials")));
        assert!(is_aws_auth_error(&anyhow!("no credentials")));
        assert!(is_aws_auth_error(&anyhow!("CredentialsError")));
        assert!(is_aws_auth_error(&anyhow!("SSO session expired")));
        assert!(is_aws_auth_error(&anyhow!("invalid_grant")));
    }

    #[test]
    fn non_auth_error_is_unchanged_and_has_no_hint() {
        let err = anyhow!("put-parameter /foo").context("connection refused");
        assert!(!is_aws_auth_error(&err));
        let rendered = format!("{:#}", add_aws_auth_hint(err));
        assert!(!rendered.contains("aws sso login"));
    }

    #[test]
    fn auth_error_hint_keeps_original_chain() {
        let err = anyhow!("Session token not found or invalid").context("UnauthorizedException");
        let rendered = format!("{:#}", add_aws_auth_hint(err));
        assert!(rendered.contains("aws sso login"));
        assert!(rendered.contains("UnauthorizedException"));
        assert!(rendered.contains("Session token not found or invalid"));
    }
}
