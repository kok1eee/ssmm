use anyhow::{Context, Result, bail};
use futures::stream::{self, StreamExt, TryStreamExt};
use sha2::{Digest, Sha256};
use std::io::{self, BufRead, Write};
use std::os::unix::io::AsRawFd;

pub async fn run_bounded<F, Fut, T>(futs: F, limit: usize) -> Result<Vec<T>>
where
    F: IntoIterator<Item = Fut>,
    Fut: std::future::Future<Output = Result<T>>,
{
    stream::iter(futs)
        .buffer_unordered(limit)
        .try_collect()
        .await
}

pub fn hash8(value: &str) -> String {
    let mut h = Sha256::new();
    h.update(value.as_bytes());
    format!("{:x}", h.finalize())[..8].to_string()
}

/// Signals that would otherwise kill the prompt and leave terminal echo off.
const HANDLED_SIGNALS: [libc::c_int; 4] =
    [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGHUP];

/// Storage for the terminal settings active before echo is disabled.
/// Read by the signal handler so it can restore echo before re-raising.
struct OriginalTermios(std::cell::UnsafeCell<std::mem::MaybeUninit<libc::termios>>);
// Safety: the termios value and fd are written once before any handler is
// installed. The tokio runtime is multi-threaded, so the handler may run on
// any thread while read_secret_tty is blocked in read_line; it only reads
// these static values and calls async-signal-safe libc functions
// (tcsetattr, signal, raise). A handler firing on another thread between the
// static write and tcsetattr could restore the pre-prompt termios just before
// echo is disabled, but that window is tiny and the guard still restores it.
unsafe impl Sync for OriginalTermios {}
static ORIGINAL_TERMIOS: OriginalTermios =
    OriginalTermios(std::cell::UnsafeCell::new(std::mem::MaybeUninit::uninit()));
static ORIGINAL_FD: std::sync::atomic::AtomicI32 =
    std::sync::atomic::AtomicI32::new(libc::STDIN_FILENO);
static PREV_HANDLERS: [std::sync::atomic::AtomicUsize; 4] = [
    std::sync::atomic::AtomicUsize::new(0),
    std::sync::atomic::AtomicUsize::new(0),
    std::sync::atomic::AtomicUsize::new(0),
    std::sync::atomic::AtomicUsize::new(0),
];

extern "C" fn restore_termios_on_signal(sig: libc::c_int) {
    use std::sync::atomic::Ordering;
    unsafe {
        let fd = ORIGINAL_FD.load(Ordering::Relaxed);
        let ptr = (*ORIGINAL_TERMIOS.0.get()).as_ptr();
        // TCSANOW never waits for output to drain, so it is safe inside a
        // handler even if output was paused (Ctrl-S) or is blocked.
        libc::tcsetattr(fd, libc::TCSANOW, ptr);
        let prev = HANDLED_SIGNALS
            .iter()
            .position(|&s| s == sig)
            .map(|i| PREV_HANDLERS[i].load(Ordering::SeqCst) as libc::sighandler_t)
            .filter(|&h| h != libc::SIG_ERR)
            .unwrap_or(libc::SIG_DFL);
        libc::signal(sig, prev);
        libc::raise(sig);
    }
}

struct TermiosGuard {
    fd: libc::c_int,
    original: libc::termios,
    prev_handlers: [(libc::c_int, libc::sighandler_t); 4],
}

impl Drop for TermiosGuard {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
            for &(sig, prev) in &self.prev_handlers {
                if prev != libc::SIG_ERR {
                    libc::signal(sig, prev);
                }
            }
        }
    }
}

/// Read a single line from stdin with terminal echo disabled, so the typed
/// value never lands in shell history, terminal scrollback (visibly), or
/// `ps`/`/proc/<pid>/cmdline`. Errors when stdin is not a TTY — we refuse
/// to silently degrade because the caller asked for an interactive secret.
///
/// The prompt is written to stderr so it doesn't pollute stdout pipelines.
/// Trailing CR/LF is stripped from the returned value. The value itself is
/// never echoed, logged, or returned through Display anywhere.
///
/// Echo is restored on normal return, read error, panic unwind (RAII guard),
/// and when the process is interrupted by SIGINT / SIGQUIT / SIGTERM / SIGHUP
/// (temporary handlers restore termios and then re-raise the same signal with
/// its previous disposition). Signals that the parent process ignored
/// (`SIG_IGN`) stay ignored.
pub fn read_secret_tty(prompt: &str) -> Result<String> {
    let stdin = io::stdin();
    let fd = stdin.as_raw_fd();
    // Safety: libc FFI on a valid fd; termios struct is zero-initialized
    // before tcgetattr writes into it. The guard restores the original
    // termios and the previous signal handlers on every normal exit path.
    unsafe {
        if libc::isatty(fd) == 0 {
            bail!("stdin is not a TTY; pass KEY=VALUE or --env <file> for non-interactive use");
        }
        let mut term: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut term) != 0 {
            bail!("tcgetattr failed: {}", io::Error::last_os_error());
        }
        let original = term;
        (*ORIGINAL_TERMIOS.0.get()).write(original);
        ORIGINAL_FD.store(fd, std::sync::atomic::Ordering::Relaxed);
        let handler = restore_termios_on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        let mut prev_handlers: [(libc::c_int, libc::sighandler_t); 4] = [(0, libc::SIG_DFL); 4];
        for (i, &sig) in HANDLED_SIGNALS.iter().enumerate() {
            let prev = libc::signal(sig, handler);
            if prev == libc::SIG_IGN {
                // Preserve an inherited ignore instead of turning it into a
                // fatal signal during the prompt.
                libc::signal(sig, libc::SIG_IGN);
                prev_handlers[i] = (sig, libc::SIG_IGN);
            } else {
                if prev != libc::SIG_ERR {
                    PREV_HANDLERS[i].store(prev as usize, std::sync::atomic::Ordering::SeqCst);
                }
                prev_handlers[i] = (sig, prev);
            }
        }
        term.c_lflag &= !libc::ECHO;
        if libc::tcsetattr(fd, libc::TCSAFLUSH, &term) != 0 {
            for &(sig, prev) in &prev_handlers {
                if prev != libc::SIG_ERR && prev != libc::SIG_IGN {
                    libc::signal(sig, prev);
                }
            }
            bail!("tcsetattr failed: {}", io::Error::last_os_error());
        }
        let guard = TermiosGuard {
            fd,
            original,
            prev_handlers,
        };

        eprint!("{}", prompt);
        io::stderr().flush().ok();

        let mut buf = String::new();
        let read_result = stdin.lock().read_line(&mut buf);

        // Restore termios and the signal handler before anything else.
        drop(guard);
        // Echo was off so the user's Enter did not produce a newline on
        // screen; emit one for layout sanity.
        eprintln!();

        read_result.context("read_line from stdin")?;
        if buf.ends_with('\n') {
            buf.pop();
        }
        if buf.ends_with('\r') {
            buf.pop();
        }
        Ok(buf)
    }
}

pub fn confirm_prompt(msg: &str) -> Result<bool> {
    print!("{} [y/N]: ", msg);
    io::stdout().flush()?;
    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    Ok(matches!(buf.trim(), "y" | "Y" | "yes" | "YES"))
}

/// How `list` should render parameter values.
///
/// Default behaviour masks SecureString values as `***`. Plain String values
/// are always shown — SSM SecureString is the only signal we have that a value
/// should be treated as secret. `--reveal` opts in to plaintext for SecureString
/// too; `--keys-only` hides values entirely.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayMode {
    /// Show only keys, no values (`--keys-only`).
    KeysOnly,
    /// SecureString masked as `***`, String shown. Default.
    Default,
    /// Show plaintext for all values including SecureString (`--reveal`).
    Reveal,
}

pub fn format_entry(
    key: &str,
    value: Option<&str>,
    secure: bool,
    mode: DisplayMode,
    indent: &str,
) -> String {
    let label = if secure { "🔒" } else { "  " };
    match mode {
        DisplayMode::KeysOnly => format!("{}{} {}", indent, label, key),
        DisplayMode::Default if secure => format!("{}{} {}=***", indent, label, key),
        DisplayMode::Default | DisplayMode::Reveal => {
            format!("{}{} {}={}", indent, label, key, value.unwrap_or(""))
        }
    }
}

pub fn print_entry(key: &str, value: Option<&str>, secure: bool, mode: DisplayMode, indent: &str) {
    println!("{}", format_entry(key, value, secure, mode, indent));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    #[test]
    fn hash8_is_deterministic_and_length_8() {
        assert_eq!(hash8("hello"), hash8("hello"));
        assert_ne!(hash8("hello"), hash8("world"));
        assert_eq!(hash8("hello").len(), 8);
    }

    #[test]
    fn format_entry_default_masks_securestring() {
        let out = format_entry(
            "API_KEY",
            Some("sk-secret-xyz"),
            true,
            DisplayMode::Default,
            "",
        );
        assert!(!out.contains("sk-secret"), "secret value leaked: {out}");
        assert!(
            out.contains("API_KEY=***"),
            "expected masked output, got {out}"
        );
    }

    #[test]
    fn format_entry_default_shows_plain_string() {
        let out = format_entry(
            "LOG_DIR",
            Some("/var/log/app"),
            false,
            DisplayMode::Default,
            "",
        );
        assert!(
            out.contains("LOG_DIR=/var/log/app"),
            "expected plain value, got {out}"
        );
    }

    #[test]
    fn format_entry_keys_only_hides_value_for_both_types() {
        let secure_out = format_entry(
            "API_KEY",
            Some("sk-secret"),
            true,
            DisplayMode::KeysOnly,
            "",
        );
        let plain_out = format_entry(
            "LOG_DIR",
            Some("/var/log"),
            false,
            DisplayMode::KeysOnly,
            "",
        );
        assert!(
            !secure_out.contains("="),
            "keys-only leaked value: {secure_out}"
        );
        assert!(
            !plain_out.contains("="),
            "keys-only leaked value: {plain_out}"
        );
        assert!(secure_out.contains("API_KEY"));
        assert!(plain_out.contains("LOG_DIR"));
    }

    #[test]
    fn format_entry_reveal_shows_securestring() {
        let out = format_entry(
            "API_KEY",
            Some("sk-secret-xyz"),
            true,
            DisplayMode::Reveal,
            "",
        );
        assert!(
            out.contains("API_KEY=sk-secret-xyz"),
            "expected revealed value, got {out}"
        );
    }

    /// Previous handler installed by the pty helper before read_secret_tty.
    /// Runs after read_secret_tty's handler restored termios and re-raised the
    /// signal. Exits 44 if ECHO is still off; otherwise re-raises with the
    /// default disposition so the parent still sees death by that signal.
    extern "C" fn verify_echo_restored_handler(sig: libc::c_int) {
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            let restored =
                libc::tcgetattr(libc::STDIN_FILENO, &mut t) == 0 && (t.c_lflag & libc::ECHO) != 0;
            if !restored {
                libc::_exit(44);
            }
            libc::signal(sig, libc::SIG_DFL);
            libc::raise(sig);
        }
    }

    /// Child half of the pty tests: re-exec'd test binary, attached to a pty.
    /// Does nothing during normal `cargo test` unless the env marker is set.
    #[test]
    fn pty_helper_child() {
        if std::env::var("SSMM_PTY_CHILD").is_err() {
            return;
        }
        unsafe {
            for sig in [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM] {
                libc::signal(
                    sig,
                    verify_echo_restored_handler as extern "C" fn(libc::c_int)
                        as libc::sighandler_t,
                );
            }
        }
        match read_secret_tty("Value: ") {
            Ok(v) => {
                let mut t: libc::termios = unsafe { std::mem::zeroed() };
                let restored = unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut t) == 0 }
                    && (t.c_lflag & libc::ECHO) != 0;
                if !restored {
                    eprintln!("ERR:echo still off");
                    std::process::exit(45);
                }
                println!("GOT:{v} ECHO_OK");
            }
            Err(e) => {
                eprintln!("ERR:{e}");
                std::process::exit(3);
            }
        }
    }

    fn run_pty_child(
        input: Option<&[u8]>,
        kill_signal: Option<libc::c_int>,
    ) -> (std::process::ExitStatus, String) {
        use std::os::fd::{FromRawFd, OwnedFd};
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0, "openpty failed: {}", io::Error::last_os_error());
        let master = unsafe { OwnedFd::from_raw_fd(master) };
        let stdin = unsafe { OwnedFd::from_raw_fd(libc::dup(slave)) };
        let stdout = unsafe { OwnedFd::from_raw_fd(libc::dup(slave)) };
        let stderr = unsafe { OwnedFd::from_raw_fd(libc::dup(slave)) };
        unsafe { libc::close(slave) };

        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.arg("--exact")
            .arg("util::tests::pty_helper_child")
            .arg("--nocapture")
            .env("SSMM_PTY_CHILD", "1")
            .stdin(Stdio::from(stdin))
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr));
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn().expect("spawn pty child");

        let mut out = Vec::new();
        let mut buf = [0u8; 256];
        loop {
            let mut pfd = libc::pollfd {
                fd: master.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let pr = unsafe { libc::poll(&mut pfd, 1, 5000) };
            assert!(pr > 0, "timed out waiting for prompt");
            let n = unsafe {
                libc::read(
                    master.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            assert!(n > 0, "pty read failed: {}", io::Error::last_os_error());
            out.extend_from_slice(&buf[..n as usize]);
            if out.windows(7).any(|w| w == b"Value: ") {
                break;
            }
        }
        if let Some(bytes) = input {
            unsafe {
                libc::write(
                    master.as_raw_fd(),
                    bytes.as_ptr() as *const libc::c_void,
                    bytes.len(),
                );
            }
        }
        if let Some(sig) = kill_signal {
            unsafe {
                libc::kill(child.id() as libc::pid_t, sig);
            }
        }
        // Drain the pty while the child exits; otherwise a child blocked on
        // pty output could never finish and wait() would deadlock.
        let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) };
        unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
        let status = loop {
            loop {
                let n = unsafe {
                    libc::read(
                        master.as_raw_fd(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                    )
                };
                if n > 0 {
                    out.extend_from_slice(&buf[..n as usize]);
                } else {
                    break;
                }
            }
            if let Some(status) = child.try_wait().expect("try_wait pty child") {
                break status;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        // Final drain of whatever the child wrote just before exiting.
        loop {
            let n = unsafe {
                libc::read(
                    master.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if n > 0 {
                out.extend_from_slice(&buf[..n as usize]);
            } else {
                break;
            }
        }
        (status, String::from_utf8_lossy(&out).into_owned())
    }

    #[test]
    fn pty_normal_input_returns_value_and_restores_echo() {
        let (status, out) = run_pty_child(Some(b"secret\n"), None);
        assert_eq!(status.code(), Some(0), "output: {out}");
        assert!(out.contains("GOT:secret ECHO_OK"), "output: {out}");
    }

    #[test]
    fn pty_ctrl_c_kills_with_sigint_and_restores_echo() {
        let (status, out) = run_pty_child(Some(b"\x03"), None);
        assert_eq!(
            status.signal(),
            Some(libc::SIGINT),
            "expected death by SIGINT (44 = ECHO still off), status={status:?} output={out}"
        );
    }

    #[test]
    fn pty_ctrl_backslash_restores_echo_and_quits() {
        let (status, out) = run_pty_child(Some(b"\x1c"), None);
        assert_eq!(
            status.signal(),
            Some(libc::SIGQUIT),
            "expected death by SIGQUIT (44 = ECHO still off), status={status:?} output={out}"
        );
    }

    #[test]
    fn pty_sigterm_restores_echo() {
        let (status, out) = run_pty_child(None, Some(libc::SIGTERM));
        assert_eq!(
            status.signal(),
            Some(libc::SIGTERM),
            "expected death by SIGTERM (44 = ECHO still off), status={status:?} output={out}"
        );
    }
}
