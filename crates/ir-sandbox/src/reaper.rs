//! Atomic process-tree spawning and reaping using `process-wrap` (`IR-301`).
//!
//! Ensures spawned child processes and any grandchildren in their process group (Unix)
//! or Job Object (Windows) are cleanly terminated and reaped on timeout, cancellation,
//! or wrapper drop, using `SIGTERM` -> grace wait -> `SIGKILL` escalation on Unix.

use anyhow::Context;
use ir_core::ExecutionOutcome;
#[cfg(windows)]
use process_wrap::tokio::JobObject;
#[cfg(unix)]
use process_wrap::tokio::ProcessGroup;
use process_wrap::tokio::{ChildWrapper, CommandWrap, KillOnDrop};
use std::any::Any;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::watch;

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

    let mut child = wrapped
        .spawn()
        .context("failed to spawn sandboxed child process")?;
    // Release any parent-side spawn guards (e.g., seccomp FD / temp handles) once inherited.
    drop(spawn_guards);

    let stdout_pipe = child.stdout().take();
    let stderr_pipe = child.stderr().take();
    let stdout_task = tokio::spawn(async move { read_capped_stream(stdout_pipe).await });
    let stderr_task = tokio::spawn(async move { read_capped_stream(stderr_pipe).await });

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
        res = child.wait() => Some(res),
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
        Some(res) => res.context("failed waiting on child process tree")?,
        None => terminate_and_reap(&mut child, config.grace_period)
            .await
            .context("failed terminating and reaping child process tree")?,
    };

    let (stdout, stderr) = if timed_out || cancelled {
        let out = tokio::time::timeout(Duration::from_secs(2), stdout_task)
            .await
            .ok()
            .and_then(Result::ok)
            .transpose()?
            .unwrap_or_default();
        let err = tokio::time::timeout(Duration::from_secs(2), stderr_task)
            .await
            .ok()
            .and_then(Result::ok)
            .transpose()?
            .unwrap_or_default();
        (out, err)
    } else {
        let out = stdout_task.await.context("stdout reader task panicked")??;
        let err = stderr_task.await.context("stderr reader task panicked")??;
        (out, err)
    };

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

#[cfg_attr(not(unix), allow(unused_variables))]
async fn terminate_and_reap(
    child: &mut Box<dyn ChildWrapper>,
    grace_period: Duration,
) -> std::io::Result<ExitStatus> {
    #[cfg(unix)]
    {
        const SIGTERM: i32 = 15;
        let _ = child.signal(SIGTERM);
        match tokio::time::timeout(grace_period, child.wait()).await {
            Ok(res) => res,
            Err(_) => {
                let _ = child.start_kill();
                child.wait().await
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = child.start_kill();
        child.wait().await
    }
}

fn extract_exit_code(status: ExitStatus, timed_out: bool, cancelled: bool) -> i32 {
    if timed_out {
        return status.code().unwrap_or(124);
    }
    if cancelled {
        return status.code().unwrap_or(130);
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

async fn read_capped_stream<R: AsyncRead + Unpin>(reader: Option<R>) -> anyhow::Result<String> {
    let Some(mut reader) = reader else {
        return Ok(String::new());
    };
    let mut captured = Vec::new();
    let mut buf = [0u8; 8192];
    let mut truncated = false;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if captured.len() < MAX_CAPTURED_STREAM_BYTES {
            let remaining = MAX_CAPTURED_STREAM_BYTES - captured.len();
            let take = n.min(remaining);
            captured.extend_from_slice(&buf[..take]);
            if take < n {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }
    let mut text = String::from_utf8_lossy(&captured).into_owned();
    if truncated {
        text.push_str("\n...[truncated]");
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn is_pid_alive(pid: i32) -> bool {
        let stat_path = format!("/proc/{pid}/stat");
        if let Ok(raw) = std::fs::read_to_string(stat_path) {
            // Treat zombie ('Z') as exited.
            if let Some(rparen) = raw.rfind(')') {
                let state = raw[rparen + 1..].trim_start().chars().next();
                return state != Some('Z');
            }
            return true;
        }
        false
    }

    #[cfg(unix)]
    async fn wait_for_pid_file(path: &std::path::Path) -> i32 {
        for _ in 0..100 {
            if let Ok(raw) = std::fs::read_to_string(path)
                && let Ok(pid) = raw.trim().parse::<i32>()
            {
                return pid;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!(
            "timed out waiting for grandchild PID file {}",
            path.display()
        );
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

        // Wait briefly for grandchild PID to be written before timeout fires.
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

        let grandchild_pid = pid_task.await.unwrap();
        // Give kernel procfs a brief moment to settle after process group termination.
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

        let grandchild_pid = pid_task.await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !is_pid_alive(grandchild_pid),
            "SIGTERM-ignoring grandchild PID {grandchild_pid} survived SIGKILL escalation"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancellation_signal_terminates_running_process_tree() {
        let (tx, rx) = watch::channel(false);
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 60"]);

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
    }
}
