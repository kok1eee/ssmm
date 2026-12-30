# ssmm — AWS SSM Parameter Store helper for team-scoped secret injection

[![build](https://img.shields.io/badge/build-cargo-orange)]() [![license](https://img.shields.io/badge/license-MIT-blue)]()

📖 **English** · [日本語](README.ja.md)

A small Rust CLI that treats AWS SSM Parameter Store as the source of truth
for a team's secrets, with a flat-key convention and tag-based overlays.

`ssmm` is exec-mode only: `ssmm exec` resolves parameters and injects them
directly into a child process's environment via `execvp` — **no `.env` file
is ever written to disk**. The `sync` command was removed; use `ssmm exec`
or generate a systemd drop-in with `ssmm migrate-to-exec` / `ssmm onboard`.

## Why another SSM wrapper?

Secrets never touch the filesystem:

- **`ssmm exec`** injects SSM values directly into a child process's
  environment via `execvp` — no file on disk. Parent environment variables
  are inherited; SSM values overlay them.

See [Security model](#security-model) for the details.

Other opinions baked in:

- Parameters live under `/<team>/<app>/<key>` — the first segment is your
  team namespace (for IAM policy scoping), the second is the app, and the key
  is flat (`kintone-api-token`, not `kintone/api/token`).
- `SecureString` vs `String` is auto-detected from the key name (conservative:
  unknown keys default to `SecureString`). Only structural-looking suffixes
  (`_path` / `_dir` / `_channel` / `_name` / `_host` / `_port` / `_region` /
  `_endpoint`) map to `String`. **`_url` is NOT in the safe list** since
  URLs commonly embed credentials (e.g. `postgres://user:pass@host/db`,
  Slack webhook URLs) — URL-bearing keys stay `SecureString` by default.
  Override per key with `--plain-key KEY` if you really need plaintext.
- Each parameter is automatically tagged `app=<app>` so you can filter
  cross-namespace by tag later.

## Install

Requires Rust 1.85+ (`edition = "2024"`).

Download a static Linux binary from GitHub Releases (`ssmm-x86_64-unknown-linux-musl` / `ssmm-aarch64-unknown-linux-musl`) with its `.sha256`, or build from source:

```bash
cargo install --git https://github.com/kok1eee/ssmm
```

(crates.io may lag behind the latest release.)

Your IAM role needs: `ssm:PutParameter`, `ssm:GetParametersByPath`,
`ssm:GetParameters`, `ssm:DescribeParameters`, `ssm:DeleteParameter(s)`,
`ssm:AddTagsToResource`, `ssm:RemoveTagsFromResource`,
`ssm:ListTagsForResource`. SSM `SecureString` uses the AWS-managed key
(`alias/aws/ssm`) by default.

## Configure your team's prefix

**ssmm requires an explicit prefix** — set it once and forget it:

```bash
# option 1: env var (recommended for systemd services)
export SSMM_PREFIX_ROOT=/myteam

# option 2: per-invocation flag
ssmm --prefix /myteam list --all
```

If neither is set, `ssmm` exits with:
```
Error: no prefix configured. Pass --prefix /<your-team> or set $SSMM_PREFIX_ROOT=/<your-team>.
```

All subcommands operate under this root prefix. Parameters end up at
`/<prefix>/<app>/<key>`.

## Quick tour

```bash
# Put a whole .env file (CWD basename becomes <app>, snake_case → dash-case)
cd your-app/
ssmm put --env .env
# ↳ /myteam/your-app/kintone-api-token (SecureString [auto: default], len=...)
# ↳ /myteam/your-app/slack-channel     (String [auto: suffix], len=...)

# Override the type per key when the heuristic gets it wrong
ssmm put --env .env --secure DATABASE_URL --secure SENTRY_DSN
ssmm put --env .env --plain-key METRICS_URL --plain-key PUBLIC_HOST
ssmm put --env .env --plain-all                  # everything String (public-config apps)

# Interactive secret entry — no-echo TTY prompt, value stays out of shell
# history / `ps` / scrollback. Same flags as `put` (--secure, --tag, ...).
ssmm set --app your-app SLACK_BOT_TOKEN
# Value for SLACK_BOT_TOKEN: ****                # input is hidden
ssmm set --app your-app SLACK_BOT_TOKEN STRIPE_SECRET_KEY   # multiple, one prompt each

# List (CWD auto-detects app name via basename)
# SecureString values are masked as `***` by default; plain String values
# (e.g. LOG_DIR) are shown. Use --reveal to decrypt SecureString too,
# or --keys-only to hide values entirely.
ssmm list                                        # 🔒 KEY=***, plain KEY=value
ssmm list --reveal                               # 🔒 KEY=actual-secret (use sparingly)
ssmm list --keys-only                            # 🔒 KEY (no values at all)
ssmm list --all                                  # across every app under /myteam
ssmm list --tag env=prod

# SSM → process env directly (chamber-style). Values never touch disk.
# Parent env is inherited; SSM values overlay.
ssmm exec -- ./run.sh --flag value       # use `--` so child flags aren't eaten
ssmm exec --app myapp --include-tag shared=true -- python -m myapp
# stderr: ssmm: exec ./run.sh with 10 variables (app=10, shared=0, overlay=0)

# Strict mode: exit non-zero if a shared / tag key is overridden by an app key
ssmm exec --app myapp --strict -- ./run.sh

# Variant overlay — `--app` is repeatable. Later --app wins on key
# collisions, so a "common" base + a variant overlay works without
# duplication. Same --app syntax on `list`.
ssmm exec --app knowledge-bot-common --app knowledge-bot-soumu -- /app/bin
# stderr: ssmm: exec /app/bin with 20 variables (apps=knowledge-bot-common:17,knowledge-bot-soumu:3, shared=0, overlay=0)
# Precedence (low → high): shared < include-tag/manifest < apps[0] < apps[1] < ... < apps[N]
# --strict makes any cross-layer collision (incl. app-vs-app) exit non-zero.

# Show one
ssmm show kintone-api-token

# Manage tags on an existing parameter
ssmm tag add kintone-api-token shared=true owner=backend
ssmm tag list kintone-api-token
ssmm tag remove kintone-api-token owner

# Dashboard of every app namespace
ssmm dirs

# Find duplicates (same key across apps, or identical values)
ssmm check --duplicates --values

# Migrate parameters — three safe steps (SSM has no soft-delete; go slow)
ssmm migrate /old-prefix/app /myteam/app                      # step 1: copy only
ssmm migrate /old-prefix/app /myteam/app --delete-old         # step 2: dry-run + backup dump
                                                              #   → <temp_dir>/ssmm-migrate-backup-<pid>-<nanos>/backup.json
ssmm migrate /old-prefix/app /myteam/app --delete-old --confirm  # step 3: actually delete sources
```

## Generating an exec-mode systemd drop-in

To switch an existing unit (for example one that used `EnvironmentFile=`) to
`ssmm exec`, generate the drop-in with `ssmm migrate-to-exec` instead of
hand-editing:

```bash
# dry-run (default): prints the proposed drop-in
ssmm migrate-to-exec \
  --unit myapp.service \
  --app myapp \
  --exec-cmd "/usr/bin/uv run python app.py --mode prod" \
  --keep-env-file /etc/defaults/common \
  --pre-exec "/usr/bin/playwright install chromium"

# actually write the drop-in and reload systemd
ssmm migrate-to-exec ... --apply
```

- `--exec-cmd` is the command to run after SSM injection. Paste the
  existing `ExecStart=` value from `systemctl cat <unit>` verbatim; ssmm
  deliberately does not auto-parse systemd's output since `show` / `cat`
  format differs across versions and drop-in resets.
- `--keep-env-file PATH` preserves non-SSM `EnvironmentFile=` entries
  (e.g. a machine-wide PATH setup). Everything else is cleared so the
  old `.env` stops being read.
- `--pre-exec CMD` repopulates `ExecStartPre=` after clearing it; useful
  when the original `ExecStartPre` mixed secret injection with other prep
  steps (playwright install, cache warm-up) — list only the steps you
  still need.
- `--apply` writes `<drop-in-dir>/exec-mode.conf` and runs
  `systemctl [--user|--system] daemon-reload`. Without `--apply` it's a
  pure stdout dry-run.
- **Revert is one command**: `rm <drop-in> && systemctl daemon-reload`.
- Tested against sdtab-managed units; the generated drop-in coexists
  with sdtab's own `<unit>.d/v2-syslog-identifier.conf` style drop-ins.
  If you later run `sdtab upgrade`, verify `exec-mode.conf` survives —
  report back if it doesn't.
- **`--cwd-app` (v0.7.0+)**: emit `WorkingDirectory=<cwd>` and drop
  `--app <app>` from the generated `ExecStart=`. The running `ssmm`
  auto-detects the app from the CWD basename, so the drop-in gets
  shorter and sdtab tables stop having to repeat the app name in the
  `cmd:` field. Run `ssmm migrate-to-exec --cwd-app` from inside the
  app's repo directory (the path you'd `cd` into) — that path becomes
  the drop-in's `WorkingDirectory=`.

  ```bash
  cd ~/scripts/myapp       # CWD basename = myapp → app myapp
  ssmm migrate-to-exec \
    --unit sdtab-myapp-sync.service \
    --app myapp \
    --exec-cmd "/home/ec2-user/.local/share/mise/shims/uv run python main_spreadsheet.py --mode bashtv" \
    --pre-exec "/home/ec2-user/.local/bin/uv run playwright install chromium" \
    --cwd-app --apply
  ```

  Resulting drop-in `ExecStart=` becomes:
  ```
  WorkingDirectory=/home/ec2-user/scripts/myapp
  ExecStart=/home/ec2-user/.cargo/bin/ssmm exec -- /home/ec2-user/.local/share/mise/shims/uv run python main_spreadsheet.py --mode bashtv
  ```

## Onboarding a greenfield app in one command

`ssmm onboard` combines `put --env <file>` and `migrate-to-exec` for apps
that are not yet in SSM. It reads the `.env`, puts each key, generates
the systemd drop-in, and runs `daemon-reload` — all from one invocation.

```bash
# dry-run (default): prints put plan + drop-in preview, reads no files
ssmm onboard \
  --unit myapp.service \
  --app myapp \
  --env ./myapp.env \
  --exec-cmd "/usr/bin/uv run python app.py --mode prod" \
  --keep-env-file /etc/defaults/common \
  --pre-exec "/usr/bin/playwright install chromium"

# actually put + write drop-in + daemon-reload
ssmm onboard ... --apply
```

- **Default is fail-if-any-key-exists.** Running `onboard` twice won't
  silently overwrite a secret you rotated between runs. Pass
  `--overwrite` to opt into replace-existing semantics. Dry-run with
  `--overwrite` still lists the colliding keys under a
  `# WILL OVERWRITE` header so destructive intent is visible.
- Empty values in the `.env` are filtered out (matching `put`'s
  behaviour), so trailing `FOO=` lines don't trigger spurious
  "would overwrite" noise.
- Values never appear in dry-run output (names and `len=N` only);
  there is a snapshot test pinning this property.
- **If apply fails partway** — SSM put succeeds but `daemon-reload`
  fails — the error tells you to `ssmm delete <app> -r` to revert the
  SSM half. The systemd drop-in if written can be removed by
  `rm <path>` (shown in the error).
- **Use `migrate-to-exec` instead** when the app is already in SSM and
  you only need to switch modes. `onboard`'s default-fail guard will
  block you from double-putting.
- **`--cwd-app` (v0.7.0+)** works the same as on `migrate-to-exec`:
  the generated drop-in gets `WorkingDirectory=<cwd>` and the
  `ExecStart=` omits `--app`, so the `cmd:` column in a sdtab table
  no longer needs to repeat the app slug. Run `ssmm onboard --cwd-app`
  from inside the app's repo directory.

## systemd integration

Works with user-scoped systemd units (as shown below) and system units alike.

```ini
# exec-mode — no .env on disk; ssmm exec replaces itself with the app,
# passing SSM values via environ.
# ~/.config/systemd/user/myapp.service
[Service]
Environment=SSMM_PREFIX_ROOT=/myteam
ExecStart=/home/you/.cargo/bin/ssmm exec --app myapp -- /opt/myapp/run.sh
```

Notes:

- `ssmm exec` uses `execvp` so systemd sees the child process directly —
  `Type=simple` semantics, signal delivery, MainPID, and journal output all
  work as if systemd had started the app itself. No supervisor wrapper.
- Always put `--` before the child command, so flags for the
  child (`--port`, `-H`, etc.) are not consumed by ssmm.
- The unit needs runtime AWS credentials/PATH to call SSM when it starts
  (e.g. an EC2 instance profile).

## Shared namespace and tag overlays

Values shared across multiple apps have two expressions in `ssmm`:

```bash
# Put a cross-app value directly under /<prefix>/shared/*
ssmm put --app shared --env /path/shared.env

# Or tag an existing per-app parameter as shared
ssmm tag add kintone-api-token shared=true

# exec automatically overlays /<prefix>/shared/* (disable with --no-shared)
# and any tag-matched parameter via --include-tag
ssmm exec --include-tag shared=true -- ./run.sh
```

Precedence when the same key name appears in multiple layers:
**app > include-tag/manifest > shared**. Conflicts are logged to stderr.

### Manifest overlays (`<prefix>/ssmm/manifests/<app>`)

For app-specific overlays that should not be visible to every app, store a
per-app JSON manifest in SSM at `<prefix>/ssmm/manifests/<app>`:

```json
["/myteam/overlay-a/foo", "/myteam/overlay-b/bar"]
```

`ssmm exec` loads the listed parameters automatically for every
requested `--app` (or the CWD basename), with the same precedence as
`--include-tag`. Units no longer need `--include-tag` flags. An empty array
(`[]`) is a valid manifest meaning "this app has no overlay dependencies".
Entries may also point to a single `/shared/<key>` parameter (e.g.
`"/myteam/shared/api-token-1234"`), which is useful with `--no-shared` to opt
in to only specific shared values. Every entry must be a **fully resolved
parameter path** (no namespace shorthand).

Apps without a per-app manifest fall back to the legacy aggregated manifest at
`<prefix>/ssmm/manifest` (`{"apps":{"<app>":[...]}}`). The legacy manifest is
read only when at least one requested app has no per-app manifest, and only a
missing per-app parameter (ParameterNotFound) triggers the fallback. Invalid
JSON, SecureString manifests, and API permission errors always fail. When
neither manifest exists, `--strict` fails instead of warning. Pass
`--no-manifest` to `exec` to skip manifests and missing warnings.

When a deliberate cross-app or layer override of a key is expected, pass
`--allow-override KEY` (repeatable or comma-separated) together with
`--strict` to allow only those keys to collide.

Manifest parameters must be **String** (not SecureString). Every runtime role
that calls `ssmm exec` needs `ssm:GetParameters` on
`<prefix>/ssmm/manifests/*` and, while the legacy fallback is in use,
`<prefix>/ssmm/manifest`. Keep manifests in your infrastructure repository and
deploy them with your usual IaC/tooling.

### Coexisting with Terraform / IaC

`<prefix>/ssmm/*` is ssmm's own metadata namespace and is typically managed
by Terraform (`aws_ssm_parameter` for `<prefix>/ssmm/manifests/<app>`). Secret
parameters under `<prefix>/<app>/*` and `<prefix>/shared/*` stay ssmm-managed.
To keep the two from fighting, ssmm **refuses to mutate anything under
`<prefix>/ssmm/*`**: `put`/`set`/`onboard`, `delete` (single or `-r`, even when
the recursive target is a parent prefix), `tag add`/`tag remove`, and
`migrate` (both destination and `--delete-old` source) fail with an error
telling you to change it in IaC instead. Reads (`list`, `show`, `exec`,
`check`, `dirs`) still work. ssmm never invokes `terraform` or reads state;
Terraform owns manifests, ssmm owns secrets.

## Auto-detection

When `--app` is omitted, `ssmm` picks the name from the current directory:

- `/home/you/services/my_api/` → `my-api` (snake_case → dash-case)
- `/home/you/services/billing-svc/` → `billing-svc`

Override with `--app <name>` any time.

## Path values and portability

SSM stores parameter values as opaque bytes; `ssmm` does not expand
shell-style shortcuts like `~` on the way in or out. When a value is a
filesystem path, prefer the `$HOME`-relative form and let the consuming
app expand it at runtime:

```
# SSM parameter (portable)
GOOGLE_SERVICE_ACCOUNT_KEY_PATH=~/.credentials/service-account.json
```

```python
# Python — app side
import os
path = os.path.expanduser(os.getenv("GOOGLE_SERVICE_ACCOUNT_KEY_PATH") or "")
```

Why this matters: a hard-coded absolute path (e.g. `/home/ec2-user/...`)
in SSM works on that one host but silently breaks local dev on a
different `$HOME`. With `~` + `expanduser`, one SSM value serves every
environment. The same applies to path-like env vars in general — store
them portable, expand on read.

## Concurrency and throttling

SSM's `PutParameter` has a low per-account TPS (~3/s for standard
parameters). `ssmm` defaults to `--write-concurrency=3` with AWS SDK
adaptive retry (`max_attempts=10`), so bulk imports complete without
manual backoff. Reads default to `--read-concurrency=10`. Both are
adjustable per invocation:

```bash
ssmm --write-concurrency 1 put --env .env     # tighter throttle-avoidance
ssmm --read-concurrency 20 list --all          # faster on high-limit accounts
```

## Advanced tier and custom KMS key

Two opt-in knobs for cases where the defaults don't fit:

```bash
# Advanced tier: raises per-parameter limit from 4KB to 8KB.
# Required for certificates, PEM keys, or large JSON blobs.
# Costs $0.05/month per Advanced parameter (Standard is free).
ssmm --advanced put --env .env

# Custom KMS key: use a team-scoped CMK instead of the default
# AWS-managed key (`alias/aws/ssm`). Useful when you want to restrict
# decrypt permission to a subset of IAM principals via key policy.
ssmm --kms-key-id alias/myteam-ssm put --env .env
```

Notes:

- `--kms-key-id` only affects **newly-created** SecureString parameters.
  Existing parameters keep their original key (AWS does not allow
  re-keying in place — delete and recreate if you need to rotate).
- When migrating values that exceed 4KB, pass `--advanced` to
  `ssmm migrate` as well, or the copy step will fail with
  `ValidationException`.
- Tier downgrade (Advanced → Standard) is not supported by SSM; once
  Advanced, the parameter stays Advanced until deleted.

## Security model

`ssmm` is **not a hardened secret manager**. It's a small SSM convenience
layer. `ssmm exec` performs `GetParametersByPath` with `--with-decryption`,
then `execvp`s the child command with SSM values added to the inherited
environment. Decrypted SecureString values live:

1. In memory on the host during the SSM fetch
2. In the child process's environment (readable via `/proc/<pid>/environ`
   to the same UID / root)

**No `.env` file is written to disk** (the `sync` command was removed).

### What `ssmm exec` protects against

- Accidental commit of plaintext `.env` to git **by replacing the source
  of truth** (you no longer have to keep a long-lived `.env` in the repo).
  This is *displacement*, not *prevention* — see "What ssmm does NOT
  cover: git-history protection" below.
- Unauthorized teammates who have SSM read permission but not host login
- Drift between hosts (central management vs hand-copied `.env` files)
- Backup exfiltration: no plaintext file, so `/opt/myapp/` backups don't
  leak secrets (unless the backup also captures process memory / `/proc`,
  which is uncommon).

### What `ssmm exec` does NOT protect against

- **Same-UID process snooping**: `/proc/<pid>/environ` is readable by
  same-UID processes (and root) once the app is running.
- **Host compromise**: attacker with filesystem/process read sees the
  process environment.
- **Systemd journal / CloudWatch log exfiltration**: `ssmm` is designed
  so that parameter **values never appear in error messages or log output**
  (only parameter names / counts / lengths / SHA-256 hashes). If you find
  a path that does leak values into stderr or journalctl, please open an
  issue — it's considered a bug. When integrating with CloudWatch /
  fluent-bit / Datadog logs, verify your own wrappers also preserve this
  discipline.

### If your threat model is stricter than this

Consider tools that avoid even same-UID environ exposure:

- **HashiCorp Vault + agent** — short-lived leases, audit logs
- **SOPS + age/KMS** — encrypted-at-rest files, decrypt in-app only
- **Runtime secret brokers** (AWS Secrets Manager SDK called from within
  the app, rotated values, scoped to short-lived in-memory handling)

### What `ssmm` does NOT cover: git-history protection

`ssmm` defends **disk** and **process environment**. It does not stop a
plaintext secret from sneaking into `git log`. Even with SSM as the
source of truth, you might:

- generate a `.env` by other tooling for local development and forget to
  `gitignore` the path,
- paste a quick `.env.staging` into the repo "just for testing",
- have a teammate commit `.env` from a fresh clone before SSM is wired up.

These are out of scope for `ssmm`. Pair it with a **deterministic
pre-commit / push scanner** so the bad commit never reaches the remote:

| layer | tool | what it catches |
|---|---|---|
| `git commit` time | [gitleaks](https://github.com/gitleaks/gitleaks) + [lefthook](https://github.com/evilmartians/lefthook) | local commits containing `KEY=value`-style secrets |
| `git push` time | GitHub [Push Protection](https://docs.github.com/en/code-security/secret-scanning/protecting-pushes-with-secret-scanning) | server-side fail-safe |
| AI-driven file writes | a `PreToolUse` Claude Code hook scanning the patch | AI assistants pasting secrets back into files |

Recommended minimum:

```bash
brew install gitleaks lefthook
# then configure lefthook to run `gitleaks protect --staged` as a
# pre-commit hook in each repo that uses ssmm.
```

See [this writeup (Zenn)](https://zenn.dev/takna/articles/secret-leak-prevention-4-layer)
for one concrete 4-layer setup. `ssmm` complements that stack — it
takes care of "where secrets live at rest", while gitleaks /
Push Protection / Claude Code hooks take care of "secrets must not
travel into git history".

## Similar tools

I haven't benchmarked against the following in detail, so treat this
as orientation, not authoritative comparison. Issues / PRs welcome if
my positioning is wrong:

- **[chamber](https://github.com/segmentio/chamber)** — SSM-backed
  exec-time env injection. `ssmm exec` is the equivalent mode in `ssmm`
  (same underlying mechanism: decrypt + `execvp` + env overlay). `ssmm`
  adds a 3-segment prefix convention `/<team>/<app>/<key>`, a shared
  namespace, and tag overlays that chamber does not model.
- **[aws-vault](https://github.com/99designs/aws-vault)** — exec-time
  AWS credential injection. Different problem (IAM credentials vs. app
  secrets) but the same "no plaintext on disk" philosophy.
- **dotenv-vault** — hosted `.env.vault` format; not AWS-native.
- **HashiCorp Vault** — full secret lifecycle management (leasing,
  rotation, audit). Different tier of tool.

### Choose ssmm when

1. Your team keeps **multiple services** that share a secret namespace
   and you want a prefix convention (`/<team>/<app>/<key>`) with IAM
   policy scoping at the team boundary.
2. You want **both** `.env` file generation (for legacy `EnvironmentFile=`
   consumers) **and** chamber-style exec-time injection from one tool,
   with one IAM policy and one mental model.
3. You want CWD-auto-detection of the app name, a shared namespace for
   cross-app values, and tag-based overlays out of the box.

### Choose something else when

- You need secret rotation, leasing, or audit logs → HashiCorp Vault.
- You're not on AWS → SOPS + age, dotenv-vault, or Doppler.
- Your app needs to fetch secrets at runtime (not at process start) →
  call the AWS Secrets Manager / Parameter Store SDK directly from the
  app.

## License

MIT. See [LICENSE](./LICENSE).
