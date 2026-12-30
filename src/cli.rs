use clap::{ArgAction, Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "ssmm",
    version,
    about = "AWS SSM Parameter Store helper for team-scoped secret injection"
)]
pub struct Cli {
    /// Root prefix all parameters live under (REQUIRED).
    /// Can also be set via $SSMM_PREFIX_ROOT env var. No default is provided
    /// — ssmm exits with an error if neither is configured.
    #[arg(long, global = true)]
    pub prefix: Option<String>,

    /// Max concurrent SSM writes (PutParameter / DeleteParameters /
    /// AddTagsToResource). Default: 3 (matches standard-parameter TPS).
    #[arg(long, global = true, value_name = "N")]
    pub write_concurrency: Option<usize>,

    /// Max concurrent SSM reads (GetParameters / DescribeParameters).
    /// Default: 10.
    #[arg(long, global = true, value_name = "N")]
    pub read_concurrency: Option<usize>,

    /// Use Advanced tier parameters (up to 8KB, $0.05/month per parameter).
    /// Default: Standard tier (4KB, free). Required for values exceeding 4KB
    /// (certificates, PEM keys, large JSON blobs).
    #[arg(long, global = true)]
    pub advanced: bool,

    /// Custom KMS key ID / ARN / alias for SecureString encryption.
    /// Default: `alias/aws/ssm` (AWS-managed key). Set to a team-scoped CMK
    /// (e.g. `alias/myteam-ssm`) to separate decrypt permissions per team.
    /// Only affects newly-created SecureString parameters; existing ones keep
    /// their original key.
    #[arg(long, global = true, value_name = "KEY")]
    pub kms_key_id: Option<String>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// List parameters for an app (CWD auto-detect if no --app).
    ///
    /// `--app` is repeatable. Multiple `--app a --app b` list each app
    /// as a separate section (same format as `--all` scoped to the
    /// specified apps).
    List {
        #[arg(long = "app", action = ArgAction::Append, value_name = "APP")]
        apps: Vec<String>,
        /// Show all parameters under the configured prefix
        #[arg(long)]
        all: bool,
        /// Hide values entirely (show keys only). Most secure option.
        /// Mutually exclusive with `--reveal`.
        #[arg(long, conflicts_with = "reveal")]
        keys_only: bool,
        /// Reveal plaintext values for SecureString parameters too. Without
        /// this, SecureString values are masked as `***`. Plain String values
        /// are always shown. Use only when you actually need to inspect the
        /// secret (e.g. one-off debugging) — prefer `ssmm show <KEY>` for
        /// single-value lookups.
        #[arg(long)]
        reveal: bool,
        /// Filter by tag (repeatable: --tag env=prod --tag owner=backend)
        #[arg(long = "tag", action = ArgAction::Append, value_name = "KEY=VALUE")]
        tags: Vec<String>,
    },
    /// Put parameters from .env or KEY=VALUE pairs
    Put(PutArgs),
    /// Delete parameters
    Delete {
        target: String,
        #[arg(long)]
        app: Option<String>,
        #[arg(long, short = 'y')]
        yes: bool,
        #[arg(long, short)]
        recursive: bool,
    },
    /// Show a single parameter value
    Show {
        key: String,
        #[arg(long)]
        app: Option<String>,
    },
    /// List all app namespaces under the configured prefix with parameter counts
    Dirs,
    /// Generate a systemd drop-in that runs a unit via `ssmm exec`
    /// (SSM values injected directly, no `.env` on disk).
    ///
    /// By default this is a dry-run: the drop-in is printed to stdout. Pass
    /// `--apply` to write the file and run `systemctl daemon-reload`. Revert
    /// by removing the drop-in file and reloading:
    ///
    ///     rm ~/.config/systemd/user/<unit>.d/exec-mode.conf && \
    ///         systemctl --user daemon-reload
    ///
    /// ssmm deliberately does NOT auto-parse the current unit's ExecStart,
    /// since systemd's show/cat output is fragile across versions and
    /// drop-in resets. Paste the command from `systemctl cat <unit>`
    /// into --exec-cmd.
    MigrateToExec(MigrateToExecArgs),
    /// Exec a command with SSM parameters injected as env vars (no .env on disk).
    ///
    /// Resolves parameters from app + shared overlay + manifest/include-tag
    /// overlay, then replaces the current process with the given command
    /// (execvp). Overlay parameters listed in
    /// <prefix>/ssmm/manifests/<app> (legacy <prefix>/ssmm/manifest fallback)
    /// are loaded automatically for the requested apps.
    /// Values never touch the filesystem. Parent environment variables are
    /// inherited; SSM values overlay them.
    ///
    /// `--app` is repeatable. `--app common --app soumu` merges both,
    /// with `soumu` overriding `common` on key collisions (last wins).
    /// Precedence: shared < include-tag/manifest < apps[0] < apps[1] < ... < apps[N].
    Exec {
        #[command(flatten)]
        overlay: OverlayOptions,
        /// Command and arguments to exec (use `--` before the command so
        /// flags destined for the child are not consumed by ssmm)
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            required = true,
            num_args = 1..,
            value_name = "CMD"
        )]
        cmd: Vec<String>,
    },
    /// Migrate parameters from an old prefix to a new prefix
    Migrate {
        old_prefix: String,
        new_prefix: String,
        /// Delete source parameters after copy. Requires --confirm to actually
        /// delete; without --confirm the command only dumps a backup and
        /// reports what WOULD be deleted (safe default).
        #[arg(long)]
        delete_old: bool,
        /// Actually perform the delete step of --delete-old. A JSON backup is
        /// written to <temp_dir>/ssmm-migrate-backup-<pid>-<nanos>/backup.json
        /// (mode 0600, dir 0700) in either case.
        #[arg(long)]
        confirm: bool,
    },
    /// Check for duplicate keys or identical values across apps
    Check {
        #[arg(long)]
        duplicates: bool,
        #[arg(long)]
        values: bool,
        /// Reveal actual values in --values output (default: SHA-256 prefix only)
        #[arg(long, requires = "values")]
        show_values: bool,
    },
    /// Manage tags on existing parameters
    Tag {
        #[command(subcommand)]
        action: TagAction,
    },
    /// Onboard a new app: put .env into SSM + write systemd drop-in in one go.
    ///
    /// Combines `put --env <file>` and `migrate-to-exec` for greenfield apps
    /// (app not yet in SSM). Dry-run by default; pass `--apply` to actually
    /// write. Dry-run checks for existing SSM keys under the app prefix and
    /// reports collisions regardless of `--overwrite`, so you can see what
    /// will change before committing.
    ///
    /// Default behaviour is fail-if-any-key-exists, to prevent silently
    /// rolling back a secret rotation that's already in SSM. Pass
    /// `--overwrite` to opt into replace-existing semantics.
    ///
    /// For apps ALREADY in SSM that you just want to switch to exec-mode,
    /// use `migrate-to-exec` instead — it skips the put step.
    Onboard(OnboardArgs),
    /// Interactively set parameter value(s) from a TTY prompt (no echo).
    ///
    /// Use for secrets you don't want in shell history, `ps`, or scrollback.
    /// One prompt per KEY, in order. Empty input aborts. Requires a TTY —
    /// for scripts, use `put KEY=VALUE` or `put --env <file>` instead.
    ///
    /// Example: `ssmm set --app talent-management SLACK_BOT_TOKEN`
    Set(SetArgs),
}

/// Options shared by put/set/onboard for parameter type selection and tags.
#[derive(Args)]
pub struct TypeOptions {
    /// Force ALL values to String (ignores per-key overrides and heuristic)
    #[arg(long)]
    pub plain_all: bool,
    /// Force specific keys to String (repeatable)
    #[arg(long = "plain-key", action = ArgAction::Append, value_name = "KEY")]
    pub plain_keys: Vec<String>,
    /// Force specific keys to SecureString (repeatable)
    #[arg(long = "secure", action = ArgAction::Append, value_name = "KEY")]
    pub secure_keys: Vec<String>,
    /// Extra tags (repeatable: --tag env=prod). `app` tag is added automatically.
    #[arg(long = "tag", action = ArgAction::Append, value_name = "KEY=VALUE")]
    pub tags: Vec<String>,
}

/// Drop-in writing options shared by migrate-to-exec and onboard.
#[derive(Args)]
pub struct DropInOptions {
    /// systemd unit name (e.g. `myapp.service`)
    #[arg(long, value_name = "UNIT")]
    pub unit: String,
    /// SSM app name to inject (dash-case tail of /<prefix>/<app>/...)
    #[arg(long)]
    pub app: String,
    /// Full command to exec after SSM injection. Paste the existing
    /// `ExecStart=` value from `systemctl cat <unit>` here.
    #[arg(long, value_name = "CMD")]
    pub exec_cmd: String,
    /// Target system-wide systemd instead of --user (default: user)
    #[arg(long)]
    pub system: bool,
    /// EnvironmentFile= entries to keep (repeatable). Written with `-`
    /// prefix so missing files don't break startup.
    #[arg(long = "keep-env-file", action = ArgAction::Append, value_name = "PATH")]
    pub keep_env_files: Vec<PathBuf>,
    /// ExecStartPre= entries to set (replaces any existing ExecStartPre).
    #[arg(long = "pre-exec", action = ArgAction::Append, value_name = "CMD")]
    pub pre_execs: Vec<String>,
    /// Absolute path to ssmm binary used in the generated ExecStart=.
    /// Default: `$HOME/.cargo/bin/ssmm`.
    #[arg(long, value_name = "PATH")]
    pub ssmm_bin: Option<PathBuf>,
    /// Actually write the drop-in and run `systemctl daemon-reload`.
    #[arg(long)]
    pub apply: bool,
    /// Omit `--app <app>` from the generated `ExecStart=` and emit
    /// `WorkingDirectory=<cwd>` instead, so the running binary auto-detects
    /// the app from the CWD basename.
    #[arg(long)]
    pub cwd_app: bool,
}

/// Overlay selection options for exec.
#[derive(Args)]
pub struct OverlayOptions {
    #[arg(long = "app", action = ArgAction::Append, value_name = "APP")]
    pub apps: Vec<String>,
    /// Skip /<prefix>/shared/* overlay (default: included)
    #[arg(long)]
    pub no_shared: bool,
    /// Skip the manifest overlay and its missing warning
    #[arg(long)]
    pub no_manifest: bool,
    /// Also include parameters matching tag (repeatable; manifest overlays load automatically)
    #[arg(long = "include-tag", action = ArgAction::Append, value_name = "KEY=VALUE")]
    pub include_tags: Vec<String>,
    /// Exit with non-zero status on any cross-layer key collision
    #[arg(long)]
    pub strict: bool,
    /// With --strict, allow intentional overrides of KEY (repeatable or comma-separated)
    #[arg(long = "allow-override", action = ArgAction::Append, value_name = "KEY")]
    pub allow_overrides: Vec<String>,
}

#[derive(Args)]
pub struct SetArgs {
    /// One or more KEY names. ssmm prompts (no echo) for each value in
    /// order. Do NOT include `=VALUE` here — use `put` for that.
    #[arg(value_name = "KEY", required = true)]
    pub keys: Vec<String>,
    #[arg(long)]
    pub app: Option<String>,
    #[command(flatten)]
    pub type_opts: TypeOptions,
}

#[derive(Args)]
pub struct PutArgs {
    #[arg(value_name = "KEY=VALUE")]
    pub pairs: Vec<String>,
    /// Read KEY=VALUE pairs from a .env file
    #[arg(long)]
    pub env: Option<PathBuf>,
    #[arg(long)]
    pub app: Option<String>,
    #[command(flatten)]
    pub type_opts: TypeOptions,
}

#[derive(Args)]
pub struct MigrateToExecArgs {
    #[command(flatten)]
    pub drop_in: DropInOptions,
}

#[derive(Args)]
pub struct OnboardArgs {
    #[command(flatten)]
    pub drop_in: DropInOptions,
    /// .env file to put into SSM (required; this is the onboard input)
    #[arg(long, value_name = "PATH")]
    pub env: PathBuf,
    #[command(flatten)]
    pub type_opts: TypeOptions,
    /// Replace existing SSM values if any keys already exist.
    #[arg(long)]
    pub overwrite: bool,
}

#[derive(Subcommand)]
pub enum TagAction {
    Add {
        key: String,
        #[arg(value_name = "KEY=VALUE", required = true)]
        tags: Vec<String>,
        #[arg(long)]
        app: Option<String>,
    },
    Remove {
        key: String,
        #[arg(value_name = "TAG_KEY", required = true)]
        tag_keys: Vec<String>,
        #[arg(long)]
        app: Option<String>,
    },
    List {
        key: String,
        #[arg(long)]
        app: Option<String>,
    },
}
