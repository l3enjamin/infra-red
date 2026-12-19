//! Atomic process-tree spawning and reaping using `process-wrap` (`IR-301`).
//!
//! Ensures spawned child processes and any grandchildren in their process group (Unix)
//! or Job Object (Windows) are cleanly terminated and reaped on normal exit, timeout,
//! cancellation, or future drop, using `SIGTERM` -> grace wait -> `SIGKILL` escalation on Unix.

use anyhow::Context;
use ir_core::ExecutionOutcome;
#[cfg(windows)]
use process_wrap::tokio::JobObject;
#[cfg(unix)]
use process_wrap::tokio::ProcessGroup;
use process_wrap::tokio::{ChildWrapper, CommandWrap, KillOnDrop};
use std::any::Any;
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::{Mutex, watch};

/// Maximum captured stdout/stderr bytes per stream (16 MiB) to bound memory usage.
pub const MAX_CAPTURED_STREAM_BYTES: usize = 16 * 1024 * 1024;

/// Configuration for [`spawn_and_reap_command`] and [`spawn_and_reap_cancellable`].
#[derive(Debug, Clone, Copy)]
pub struct ReapConfig {
    /// Optional wall-clock execution timeout.
    pub timeout: Option<Duration>,
    /// Grace window after `SIGTERM` before escalating to `SIGKILL` on Unix.
    pub grace_period: Duration,
}

impl Default for ReapConfig {
    fn default() -> Self {
        Self {
            timeout: None,
            grace_period: Duration::from_secs(2),
        }
    }
}

/// Captured outcome plus timeout/cancellation metadata returned by the reaper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReapResult {
    pub outcome: ExecutionOutcome,
    pub timed_out: bool,
    pub cancelled: bool,
}

/// Drop guard ensuring any remaining child process tree / Unix process group is killed
/// immediately if the enclosing `spawn_and_reap_*` future is dropped or cancelled mid-flight.
struct ChildTreeDropGuard {
    child: Option<Box<dyn ChildWrapper>>,
    #[cfg(unix)]
    pgid: Option<i32>,
}

impl ChildTreeDropGuard {
    fn new(child: Box<dyn ChildWrapper>) -> Self {
        #[cfg(unix)]
        let pgid = child.id().and_then(|pid| i32::try_from(pid).ok());
        Self {
            child: Some(child),
            #[cfg(unix)]
            pgid,
        }
    }

    fn child_mut(&mut self) -> &mut Box<dyn ChildWrapper> {
        self.child
            .as_mut()
            .expect("child guard accessed after disarm")
    }

    fn disarm(&mut self) {
        self.child = None;
    }
}

impl Drop for ChildTreeDropGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
            #[cfg(unix)]
            if let Some(pgid) = self.pgid
                && pgid > 0
            {
                // SAFETY: `pgid` came directly from `ProcessGroup::leader()`'s spawned leader PID.
                unsafe {
                    libc::kill(-pgid, libc::SIGKILL);
                }
            }
        }
    }
}

#[cfg(unix)]
fn pgid_has_alive_members(pgid: Option<i32>) -> bool {
    let Some(pgid) = pgid.filter(|&p| p > 0) else {
        return false;
    };
    // SAFETY: `kill(-pgid, 0)` probes process-group existence without delivering a signal.
    let rc = unsafe { libc::kill(-pgid, 0) };
    if rc == 0 {
        return true;
    }
    let err = std::io::Error::last_os_error();
    err.raw_os_error() != Some(libc::ESRCH)
}

#[cfg(unix)]
fn signal_pgid(pgid: Option<i32>, sig: i32) {
    let Some(pgid) = pgid.filter(|&p| p > 0) else {
        return;
    };
    // SAFETY: `pgid` is positive and owned by this spawned process-group leader.
    unsafe {
        libc::kill(-pgid, sig);
    }
}

#[cfg(unix)]
async fn wait_pgid_gone(pgid: Option<i32>, max_wait: Duration) {
    if !pgid_has_alive_members(pgid) {
        return;
    }
    let deadline = Instant::now() + max_wait;
    while Instant::now() < deadline {
        if !pgid_has_alive_members(pgid) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Spawns `cmd` inside an OS-native process group (Unix) or Job Object (Windows),
/// drains stdout/stderr concurrently, and reaps the entire process tree on completion or timeout.
pub async fn spawn_and_reap_command(
    cmd: Command,
    config: ReapConfig,
) -> anyhow::Result<ReapResult> {
    spawn_and_reap_internal(cmd, config, None, Vec::new()).await
}

/// Like [`spawn_and_reap_command`], but also watches an external cooperative cancellation signal.
pub async fn spawn_and_reap_cancellable(
    cmd: Command,
    config: ReapConfig,
    cancel: Option<watch::Receiver<bool>>,
) -> anyhow::Result<ReapResult> {
    spawn_and_reap_internal(cmd, config, cancel, Vec::new()).await
}

pub(crate) async fn spawn_and_reap_with_guards(
    cmd: Command,
    config: ReapConfig,
    cancel: Option<watch::Receiver<bool>>,
    spawn_guards: Vec<Box<dyn Any + Send>>,
) -> anyhow::Result<ReapResult> {
    spawn_and_reap_internal(cmd, config, cancel, spawn_guards).await
}

#[derive(Default)]
struct SharedStreamBuffer {
    bytes: Mutex<Vec<u8>>,
    truncated: AtomicBool,
}

impl SharedStreamBuffer {
    async fn render(&self) -> String {
        let guard = self.bytes.lock().await;
        let mut text = String::from_utf8_lossy(&guard).into_owned();
        if self.truncated.load(Ordering::Relaxed) {
            text.push_str("\n...[truncated]");
        }
        text
    }
}

async fn spawn_and_reap_internal(
    mut cmd: Command,
    config: ReapConfig,
    cancel: Option<watch::Receiver<bool>>,
    spawn_guards: Vec<Box<dyn Any + Send>>,
) -> anyhow::Result<ReapResult> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut wrapped = CommandWrap::from(cmd);
    #[cfg(unix)]
    wrapped.wrap(ProcessGroup::leader());
    #[cfg(windows)]
    wrapped.wrap(JobObject);
    wrapped.wrap(KillOnDrop);

    let child = wrapped
        .spawn()
        .context("failed to spawn sandboxed child process")?;
    let mut guard = ChildTreeDropGuard::new(child);
    #[cfg(unix)]
    let pgid = guard.pgid;
    // Release any parent-side spawn guards (e.g., seccomp FD / temp handles) once inherited.
    drop(spawn_guards);

    let stdout_pipe = guard.child_mut().stdout().take();
    let stderr_pipe = guard.child_mut().stderr().take();
    let stdout_buf = Arc::new(SharedStreamBuffer::default());
    let stderr_buf = Arc::new(SharedStreamBuffer::default());

    let stdout_buf_task = Arc::clone(&stdout_buf);
    let stderr_buf_task = Arc::clone(&stderr_buf);
    let mut stdout_task =
        tokio::spawn(async move { read_capped_stream(stdout_pipe, stdout_buf_task).await });
    let mut stderr_task =
        tokio::spawn(async move { read_capped_stream(stderr_pipe, stderr_buf_task).await });

    let mut timed_out = false;
    let mut cancelled = false;

    let timeout_fut = async {
        match config.timeout {
            Some(dur) => tokio::time::sleep(dur).await,
            None => std::future::pending::<()>().await,
        }
    };
    let cancel_fut = wait_for_cancel(cancel);

    let status_res = tokio::select! {
        res = guard.child_mut().wait() => Some(res),
        () = timeout_fut => {
            timed_out = true;
            None
        }
        () = cancel_fut => {
            cancelled = true;
            None
        }
    };

    let status = match status_res {
        Some(res) => {
            let status = res.context("failed waiting on child process tree")?;
            // Ensure no orphaned process-group descendants remain holding stdio pipes open
            // if the leader exited cleanly while leaving detached background children.
            #[cfg(unix)]
            if pgid_has_alive_members(pgid) {
                signal_pgid(pgid, libc::SIGTERM);
                wait_pgid_gone(pgid, config.grace_period.min(Duration::from_millis(250))).await;
                if pgid_has_alive_members(pgid) {
                    signal_pgid(pgid, libc::SIGKILL);
                    wait_pgid_gone(pgid, Duration::from_secs(2)).await;
                }
            }
            status
        }
        None => {
            #[cfg(unix)]
            {
                terminate_and_reap(guard.child_mut(), pgid, config.grace_period)
                    .await
                    .context("failed terminating and reaping child process tree")?
            }
            #[cfg(not(unix))]
            {
                terminate_and_reap(guard.child_mut(), config.grace_period)
                    .await
                    .context("failed terminating and reaping child process tree")?
            }
        }
    };

    guard.disarm();

    let drain_budget = Duration::from_secs(2);
    let stdout = drain_stream(&mut stdout_task, &stdout_buf, drain_budget).await?;
    let stderr = drain_stream(&mut stderr_task, &stderr_buf, drain_budget).await?;
    let exit_code = extract_exit_code(status, timed_out, cancelled);

    Ok(ReapResult {
        outcome: ExecutionOutcome {
            exit_code,
            stdout,
            stderr,
        },
        timed_out,
        cancelled,
    })
}

async fn drain_stream(
    handle: &mut tokio::task::JoinHandle<anyhow::Result<()>>,
    buf: &SharedStreamBuffer,
    timeout: Duration,
) -> anyhow::Result<String> {
    if let Ok(res) = tokio::time::timeout(timeout, &mut *handle).await {
        res.context("stream reader task panicked")??;
    } else {
        handle.abort();
    }
    Ok(buf.render().await)
}

async fn wait_for_cancel(cancel: Option<watch::Receiver<bool>>) {
    let Some(mut rx) = cancel else {
        std::future::pending::<()>().await;
        return;
    };
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

#[cfg(unix)]
async fn terminate_and_reap(
    child: &mut Box<dyn ChildWrapper>,
    pgid: Option<i32>,
    grace_period: Duration,
) -> std::io::Result<ExitStatus> {
    let _ = child.signal(libc::SIGTERM);
    if pgid_has_alive_members(pgid) {
        signal_pgid(pgid, libc::SIGTERM);
    }

    let deadline = Instant::now() + grace_period;
    let mut leader_status: Option<ExitStatus> = None;

    // Poll `try_wait()` AND process-group existence instead of letting `ProcessGroupChild::wait`
    // cache `Exited` mid-timeout before all grandchildren exit on SIGTERM.
    while Instant::now() < deadline {
        if leader_status.is_none()
            && let Some(status) = child.try_wait()?
        {
            leader_status = Some(status);
        }
        if let Some(status) = leader_status
            && !pgid_has_alive_members(pgid)
        {
            return Ok(status);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    if leader_status.is_none() {
        let _ = child.start_kill();
    }
    if leader_status.is_none() || pgid_has_alive_members(pgid) {
        signal_pgid(pgid, libc::SIGKILL);
        wait_pgid_gone(pgid, Duration::from_secs(2)).await;
    }

    match leader_status {
        Some(status) => Ok(status),
        None => child.wait().await,
    }
}

#[cfg(not(unix))]
async fn terminate_and_reap(
    child: &mut Box<dyn ChildWrapper>,
    _grace_period: Duration,
) -> std::io::Result<ExitStatus> {
    let _ = child.start_kill();
    child.wait().await
}

fn extract_exit_code(status: ExitStatus, timed_out: bool, cancelled: bool) -> i32 {
    if timed_out {
        return 124;
    }
    if cancelled {
        return 130;
    }
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    1
}

async fn read_capped_stream<R: AsyncRead + Unpin>(
    reader: Option<R>,
    shared: Arc<SharedStreamBuffer>,
) -> anyhow::Result<()> {
    let Some(mut reader) = reader else {
        return Ok(());
    };
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let mut guard = shared.bytes.lock().await;
        if guard.len() < MAX_CAPTURED_STREAM_BYTES {
            let remaining = MAX_CAPTURED_STREAM_BYTES - guard.len();
            let take = n.min(remaining);
            guard.extend_from_slice(&buf[..take]);
            if take < n {
                shared.truncated.store(true, Ordering::Relaxed);
            }
        } else {
            shared.truncated.store(true, Ordering::Relaxed);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn is_pid_alive(pid: u32) -> bool {
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            return true;
        }
        matches!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        )
    }

    #[cfg(unix)]
    async fn wait_for_pid_file(pid_path: &std::path::Path) -> u32 {
        for _ in 0..100 {
            if let Ok(raw) = std::fs::read_to_string(pid_path)
                && let Ok(pid) = raw.trim().parse::<u32>()
            {
                return pid;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("timed out waiting for PID file {}", pid_path.display());
    }

    #[tokio::test]
    async fn spawn_and_reap_captures_stdout_stderr_and_exit_code() {
        #[cfg(unix)]
        let cmd = {
            let mut c = Command::new("sh");
            c.args(["-c", "printf 'hello out'; printf 'hello err' >&2; exit 7"]);
            c
        };
        #[cfg(windows)]
        let cmd = {
            let mut c = Command::new("cmd");
            c.args(["/C", "echo hello out & echo hello err 1>&2 & exit /B 7"]);
            c
        };

        let result = spawn_and_reap_command(cmd, ReapConfig::default())
            .await
            .unwrap();
        assert!(!result.timed_out);
        assert!(!result.cancelled);
        assert_eq!(result.outcome.exit_code, 7);
        assert!(result.outcome.stdout.contains("hello out"));
        assert!(result.outcome.stderr.contains("hello err"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_reaps_orphan_grandchild_processes() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("grandchild.pid");

        let mut cmd = Command::new("sh");
        cmd.args([
            "-c",
            &format!(
                "sleep 60 >/dev/null 2>&1 & echo $! > \"{}\"; wait",
                pid_file.display()
            ),
        ]);

        let pid_file_poll = pid_file.clone();
        let pid_task = tokio::spawn(async move { wait_for_pid_file(&pid_file_poll).await });

        let result = spawn_and_reap_command(
            cmd,
            ReapConfig {
                timeout: Some(Duration::from_millis(500)),
                grace_period: Duration::from_millis(250),
            },
        )
        .await
        .unwrap();
        assert!(result.timed_out);
        assert_eq!(result.outcome.exit_code, 124);

        let grandchild_pid = pid_task.await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !is_pid_alive(grandchild_pid),
            "orphan grandchild PID {grandchild_pid} survived timeout reap"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sigterm_ignoring_process_tree_escalates_to_sigkill() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("stubborn.pid");

        let mut cmd = Command::new("sh");
        cmd.args([
            "-c",
            &format!(
                "trap '' TERM; sleep 60 >/dev/null 2>&1 & echo $! > \"{}\"; while true; do sleep 1; done",
                pid_file.display()
            ),
        ]);

        let pid_file_poll = pid_file.clone();
        let pid_task = tokio::spawn(async move { wait_for_pid_file(&pid_file_poll).await });

        let result = spawn_and_reap_command(
            cmd,
            ReapConfig {
                timeout: Some(Duration::from_millis(450)),
                grace_period: Duration::from_millis(150),
            },
        )
        .await
        .unwrap();
        assert!(result.timed_out);
        assert_eq!(result.outcome.exit_code, 124);

        let grandchild_pid = pid_task.await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !is_pid_alive(grandchild_pid),
            "SIGTERM-ignoring grandchild PID {grandchild_pid} survived SIGKILL escalation"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn leader_exiting_on_sigterm_while_grandchild_ignores_sigterm_still_escalates() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("leader-dies-first.pid");

        // Subshell ignores SIGTERM while leader exits 0 on SIGTERM.
        let mut cmd = Command::new("sh");
        cmd.args([
            "-c",
            &format!(
                "(trap '' TERM; echo $$ > \"{}\"; sleep 60) & trap 'exit 0' TERM; wait",
                pid_file.display()
            ),
        ]);

        let pid_file_poll = pid_file.clone();
        let pid_task = tokio::spawn(async move { wait_for_pid_file(&pid_file_poll).await });

        let result = spawn_and_reap_command(
            cmd,
            ReapConfig {
                timeout: Some(Duration::from_millis(400)),
                grace_period: Duration::from_millis(120),
            },
        )
        .await
        .unwrap();
        assert!(result.timed_out);
        assert_eq!(result.outcome.exit_code, 124);

        let grandchild_pid = pid_task.await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !is_pid_alive(grandchild_pid),
            "grandchild {grandchild_pid} survived after leader exited 0 on SIGTERM"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn normal_exit_with_detached_grandchild_and_future_drop_reap_grandchildren() {
        // Case 1: leader spawns detached grandchild keeping stdout open, then exits 0.
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("detached.pid");
        let mut cmd = Command::new("sh");
        cmd.args([
            "-c",
            &format!(
                "echo partial-out; sleep 60 & echo $! > \"{}\"; exit 0",
                pid_file.display()
            ),
        ]);
        let res = spawn_and_reap_command(
            cmd,
            ReapConfig {
                timeout: Some(Duration::from_secs(5)),
                grace_period: Duration::from_millis(100),
            },
        )
        .await
        .unwrap();
        assert_eq!(res.outcome.exit_code, 0);
        assert!(res.outcome.stdout.contains("partial-out"));
        let detached_pid: u32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !is_pid_alive(detached_pid),
            "detached grandchild {detached_pid} survived normal leader exit"
        );

        // Case 2: dropping future mid-execution kills the entire process group immediately.
        let drop_pid_file = dir.path().join("dropped.pid");
        let mut cmd2 = Command::new("sh");
        cmd2.args([
            "-c",
            &format!(
                "sleep 60 >/dev/null 2>&1 & echo $! > \"{}\"; wait",
                drop_pid_file.display()
            ),
        ]);
        let reap_fut = spawn_and_reap_command(cmd2, ReapConfig::default());
        tokio::select! {
            _ = reap_fut => unreachable!("sleep 60 finished unexpectedly"),
            pid = wait_for_pid_file(&drop_pid_file) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                assert!(
                    !is_pid_alive(pid),
                    "grandchild {pid} survived future drop"
                );
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancellation_signal_terminates_running_process_tree() {
        let (tx, rx) = watch::channel(false);
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "echo cancel-partial; trap 'exit 0' TERM; sleep 60"]);

        let trigger = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let _ = tx.send(true);
        });

        let result = spawn_and_reap_cancellable(
            cmd,
            ReapConfig {
                timeout: Some(Duration::from_secs(10)),
                grace_period: Duration::from_millis(150),
            },
            Some(rx),
        )
        .await
        .unwrap();
        trigger.await.unwrap();

        assert!(result.cancelled);
        assert!(!result.timed_out);
        assert_eq!(result.outcome.exit_code, 130);
        assert!(result.outcome.stdout.contains("cancel-partial"));
    }
}
