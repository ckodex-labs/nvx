use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::guest::sys::{
    self, ChildStatus, Errno, FileDescriptor, Mode, OpenFlags, ProcessId, c_string,
};
use crate::protocol::{
    self, APP_CANCEL, APP_EXIT, APP_STDERR, APP_STDOUT, BUSY, CWD_FAILED, GuestExecPayload,
    LAUNCH_FAILED, OUTER_DATA, OUTER_RESET,
};

use super::AgentConfig;
use super::cgroup;
use super::diagnostics::with_description;
use super::exec_config;
use super::launch::{LAUNCH_STAGE_CWD, SpawnRequest};
use super::seam::{System, path_c_string};
use super::session::{DataFailureKind, Session};
use super::tty;

/// Maximum bytes read from one output descriptor at a time.
const OUTPUT_CHUNK_BYTES: usize = 32 * 1024;
/// Readiness-poll interval, in milliseconds.
const POLL_INTERVAL_MS: u16 = 25;
/// Number of bounded attempts to open a sandbox barrier writer.
const BARRIER_ATTEMPTS: usize = 500;

/// Executes one validated workload request and streams its terminal outcome.
pub(crate) fn run(
    system: &mut impl System,
    session: &mut Session,
    config: &AgentConfig,
    request_id: u64,
    execution: &GuestExecPayload,
) -> Result<(), Errno> {
    if config.direct {
        if let Err(error) = cgroup::prepare(system) {
            super::diagnostics::error(system, "exec-cgroup", error as i32);
            return session.send_error(request_id, 125, LAUNCH_FAILED);
        }
        match cgroup::verify_empty(system) {
            Ok(false) => {}
            Ok(true) => {
                super::diagnostics::error(system, "exec-cgroup-verify", Errno::EBUSY as i32);
                return session.send_error(request_id, 125, "containment-failed");
            }
            Err(error) => {
                super::diagnostics::error(system, "exec-cgroup-verify", error as i32);
                return session.send_error(request_id, 125, "containment-failed");
            }
        }
    }
    if let Err(failure) = validate_launch_environment(system, config, execution) {
        match failure {
            EnvironmentFailure::Child(error, diagnostic) => {
                let message = with_description(diagnostic, error);
                session.send_app(APP_STDERR, request_id, 0, &message)?;
                return session.send_app(APP_EXIT, request_id, 125, b"exit");
            }
            EnvironmentFailure::Launch(error) => {
                super::diagnostics::error(system, "exec-launch", error as i32);
                return session.send_error(request_id, 125, LAUNCH_FAILED);
            }
        }
    }
    if !config.direct && create_barrier(system).is_err() {
        return session.send_error(request_id, 125, LAUNCH_FAILED);
    }

    let Ok(Launched {
        child,
        stdout,
        stderr,
        report,
    }) = launch(system, config, execution)
    else {
        unlink_barrier(system);
        return session.send_error(request_id, 125, LAUNCH_FAILED);
    };
    let mut launch_failed =
        tty::make_nonblocking(&stdout).is_err() || tty::make_nonblocking(&stderr).is_err();
    if !launch_failed && !config.direct {
        launch_failed = cgroup::write_container_pid(system, child).is_err()
            || release_barrier(system, child).is_err();
    }
    if launch_failed {
        cgroup::terminate(system, config.direct, child);
        let _ = sys::wait(child);
        unlink_barrier(system);
        return session.send_error(request_id, 125, LAUNCH_FAILED);
    }
    unlink_barrier(system);
    let mut stdout_pipe = Some(stdout);
    let mut stderr_pipe = Some(stderr);

    let started = Instant::now();
    let mut output_bytes = 0usize;
    let mut timed_out = false;
    let mut output_limited = false;
    let mut cancelled = false;
    let mut session_lost = false;
    let mut stragglers_killed = false;
    let mut wait_status = None;

    while wait_status.is_none() || stdout_pipe.is_some() || stderr_pipe.is_some() {
        let ready = match sys::readable_or_hung_up(
            [
                stdout_pipe.as_ref(),
                stderr_pipe.as_ref(),
                (!session_lost).then_some(session.descriptor()),
            ],
            POLL_INTERVAL_MS,
        ) {
            Ok(ready) => ready,
            Err(Errno::EINTR) => [false; 3],
            Err(_) => {
                cgroup::terminate(system, config.direct, child);
                [false; 3]
            }
        };
        if !session_lost && ready[2] {
            let control = match handle_control(system, session, request_id) {
                Ok(control) => control,
                Err(error) => {
                    cgroup::terminate(system, config.direct, child);
                    let _ = sys::wait(child);
                    return Err(error);
                }
            };
            match control {
                ExecControl::None => {}
                ExecControl::Cancel if wait_status.is_none() && !cancelled => {
                    cancelled = true;
                    cgroup::terminate(system, config.direct, child);
                }
                ExecControl::Cancel => {}
                ExecControl::SessionLost => {
                    session_lost = true;
                    cgroup::terminate(system, config.direct, child);
                }
            }
        }
        let mut read_output = |pipe: Option<&FileDescriptor>, readable: bool, kind: u8| match pipe {
            Some(pipe) if readable && session_lost => drain(pipe),
            Some(pipe) if readable => stream(session, request_id, pipe, kind, &mut output_bytes),
            _ => StreamResult::Open,
        };
        let stdout_result = read_output(stdout_pipe.as_ref(), ready[0], APP_STDOUT);
        let stderr_result = read_output(stderr_pipe.as_ref(), ready[1], APP_STDERR);
        if stdout_result == StreamResult::Closed {
            stdout_pipe = None;
        }
        if stderr_result == StreamResult::Closed {
            stderr_pipe = None;
        }
        if stdout_result.is_failure() || stderr_result.is_failure() {
            output_limited =
                stdout_result == StreamResult::Limited || stderr_result == StreamResult::Limited;
            cgroup::terminate(system, config.direct, child);
        }
        cgroup::reap(child, &mut wait_status);
        if wait_status.is_some()
            && config.direct
            && !stragglers_killed
            && (stdout_pipe.is_some() || stderr_pipe.is_some())
        {
            stragglers_killed = true;
            let _ = cgroup::kill(system);
        }
        if wait_status.is_none()
            && execution.timeout_ms != 0
            && started.elapsed() >= Duration::from_millis(u64::from(execution.timeout_ms))
        {
            timed_out = true;
            cgroup::terminate(system, config.direct, child);
        }
        if (timed_out || output_limited || cancelled || session_lost)
            && wait_status.is_none()
            && let Some(status) = sys::wait(child)
        {
            wait_status = Some(status);
        }
    }

    let launch_report = report.map_or(Ok(None), read_launch_failure);
    if config.direct
        && let Err(error) = cgroup::settle(system)
    {
        super::diagnostics::error(system, "exec-cgroup-settle", error as i32);
        return if session_lost {
            Ok(())
        } else {
            session.send_error(request_id, 125, "containment-failed")
        };
    }
    if session_lost {
        return Ok(());
    }
    match launch_report {
        Ok(Some((LAUNCH_STAGE_CWD, status))) => {
            return refuse_cwd(session, request_id, execution, status);
        }
        Ok(Some((_, status))) => {
            super::diagnostics::error(system, "exec-launch", status);
            return session.send_error(request_id, 125, LAUNCH_FAILED);
        }
        Err(error) => {
            super::diagnostics::error(system, "exec-launch-report", error as i32);
        }
        Ok(None) => {}
    }
    if cancelled {
        session.send_app(
            APP_EXIT,
            request_id,
            128 + sys::Signal::SIGKILL as i32,
            b"cancelled",
        )
    } else if timed_out {
        session.send_app(APP_EXIT, request_id, 124, b"timeout")
    } else if output_limited {
        session.send_app(APP_EXIT, request_id, 125, b"output-limit")
    } else {
        match wait_status {
            Some(ChildStatus::Exited(status)) => {
                session.send_app(APP_EXIT, request_id, status, b"exit")
            }
            Some(ChildStatus::Signaled(signal)) => {
                session.send_app(APP_EXIT, request_id, 128 + signal, b"signal")
            }
            Some(ChildStatus::Other) | None => {
                session.send_app(APP_EXIT, request_id, 125, b"failed")
            }
        }
    }
}

/// A spawned workload and the parent's ends of its pipes.
struct Launched {
    /// The workload process, which leads its own process group.
    child: ProcessId,
    /// Reader of the workload's standard output.
    stdout: FileDescriptor,
    /// Reader of the workload's standard error.
    stderr: FileDescriptor,
    /// Reader of the direct child's launch report, absent in sandbox mode.
    report: Option<FileDescriptor>,
}

/// Creates the workload's pipes and sealed configuration, then spawns it.
///
/// The configuration and the child's pipe ends close when this returns, as the C agent closed
/// them after `fork`.
fn launch(
    system: &mut impl System,
    config: &AgentConfig,
    execution: &GuestExecPayload,
) -> Result<Launched, Errno> {
    let (stdout, stdout_writer) = sys::create_pipe()?;
    let (stderr, stderr_writer) = sys::create_pipe()?;
    let config_fd = exec_config::create(execution, config.direct)?;
    let (report, report_writer) = if config.direct {
        let (reader, writer) = sys::create_pipe()?;
        (Some(reader), Some(writer))
    } else {
        (None, None)
    };
    let child = system.spawn(SpawnRequest {
        config,
        execution,
        config_fd: &config_fd,
        stdout_pipe: (&stdout, &stdout_writer),
        stderr_pipe: (&stderr, &stderr_writer),
        launch_pipe: report.as_ref().zip(report_writer.as_ref()),
        barrier_override: None,
        stdin_pipe: None,
        pty: None,
    })?;
    Ok(Launched {
        child,
        stdout,
        stderr,
        report,
    })
}

/// Failure discovered before the fork boundary.
#[derive(Debug)]
enum EnvironmentFailure {
    /// Failure whose exact stderr text belongs to the would-be child.
    Child(Errno, &'static [u8]),
    /// Parent-side launch validation failure.
    Launch(Errno),
}

/// Validates all environment mutations before allocating child resources.
fn validate_launch_environment(
    system: &mut impl System,
    config: &AgentConfig,
    execution: &GuestExecPayload,
) -> Result<(), EnvironmentFailure> {
    if config.direct {
        for (name, value) in [
            (c"HOME", config.home.as_c_str()),
            (c"USER", config.user.as_c_str()),
            (c"LOGNAME", config.user.as_c_str()),
        ] {
            if let Err(error) = system.validate_environment(name, value) {
                return Err(EnvironmentFailure::Child(
                    error,
                    b"nvx-managed-agent: cannot configure workload environment: ",
                ));
            }
        }
        if execution.environment.is_none() || execution.inherit_default_env {
            let pwd = c_string(execution.cwd.as_deref().unwrap_or(b"/"))
                .map_err(EnvironmentFailure::Launch)?;
            system
                .validate_environment(c"PWD", &pwd)
                .map_err(EnvironmentFailure::Launch)?;
        }
    } else if let Err(error) = system.validate_environment(c"NVX_EXEC_CONFIG_FD", c"0") {
        return Err(EnvironmentFailure::Child(
            error,
            b"nvx-managed-agent: cannot export execution configuration: ",
        ));
    }
    Ok(())
}

/// Sends the C-compatible stderr and application error for a cwd failure.
fn refuse_cwd(
    session: &mut Session,
    request_id: u64,
    execution: &GuestExecPayload,
    status: i32,
) -> Result<(), Errno> {
    let cwd = execution.cwd.as_deref().unwrap_or(b"/");
    let prefix = [
        b"nvx-managed-agent: cannot enter working directory ".as_slice(),
        cwd,
        b": ",
    ]
    .concat();
    let diagnostic = with_description(&prefix, Errno::from_raw(status));
    session.send_app(APP_STDERR, request_id, 0, &diagnostic)?;
    session.send_error(request_id, status, CWD_FAILED)
}

/// Control action observed while a workload is active.
#[derive(Clone, Copy)]
enum ExecControl {
    /// No action applies to the active workload.
    None,
    /// The host cancelled the active workload.
    Cancel,
    /// A reset detached this workload's session.
    SessionLost,
}

/// Processes one control-console record while a workload runs.
fn handle_control(
    system: &mut impl System,
    session: &mut Session,
    exec_id: u64,
) -> Result<ExecControl, Errno> {
    let record = session.read_record().inspect_err(|error| {
        super::diagnostics::error(system, "exec-outer-read", *error as i32);
    })?;
    if record.header.record_type == OUTER_RESET {
        session.acknowledge_reset(&record)?;
        return Ok(ExecControl::SessionLost);
    }
    if record.header.record_type != OUTER_DATA {
        super::diagnostics::error(system, "exec-record", i32::from(record.header.record_type));
        return Err(Errno::EPROTO);
    }
    let request = match session.validate_data(&record) {
        Ok(request) => request,
        Err(failure) => {
            if failure.kind != DataFailureKind::Credit {
                super::diagnostics::error(
                    system,
                    "exec-record",
                    i32::from(record.header.record_type),
                );
            }
            return Err(failure.into_error());
        }
    };
    if request.kind == APP_CANCEL {
        return Ok(
            if request.payload.is_empty() && request.request_id == exec_id {
                ExecControl::Cancel
            } else {
                ExecControl::None
            },
        );
    }
    session.send_error(request.request_id, Errno::EBUSY as i32, BUSY)?;
    Ok(ExecControl::None)
}

/// Result of draining one nonblocking output descriptor.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamResult {
    /// The descriptor remains open and currently has no more data.
    Open,
    /// End of file closed the descriptor.
    Closed,
    /// Reading or forwarding output failed.
    Failed,
    /// Forwarding another chunk would exceed the output cap.
    Limited,
}

impl StreamResult {
    /// Returns whether the workload must be terminated for this result.
    fn is_failure(self) -> bool {
        matches!(self, Self::Failed | Self::Limited)
    }
}

/// Reads and forwards all currently available output from one descriptor.
fn stream(
    session: &mut Session,
    request_id: u64,
    descriptor: &FileDescriptor,
    kind: u8,
    output_bytes: &mut usize,
) -> StreamResult {
    let mut buffer = [0u8; OUTPUT_CHUNK_BYTES];
    loop {
        let count = descriptor.read(&mut buffer);
        if let Ok(count) = count
            && count > 0
        {
            if *output_bytes > protocol::MAX_OUTPUT_BYTES - count {
                return StreamResult::Limited;
            }
            *output_bytes += count;
            if session
                .send_app(kind, request_id, 0, &buffer[..count])
                .is_err()
            {
                return StreamResult::Failed;
            }
        } else if matches!(count, Ok(0)) {
            return StreamResult::Closed;
        } else {
            match count {
                Err(sys::Errno::EINTR) => {}
                Err(sys::Errno::EAGAIN) => return StreamResult::Open,
                Err(_) | Ok(_) => return StreamResult::Failed,
            }
        }
    }
}

/// Discards currently available bytes after the control session is lost.
fn drain(descriptor: &FileDescriptor) -> StreamResult {
    let mut buffer = [0u8; OUTPUT_CHUNK_BYTES];
    loop {
        match descriptor.read(&mut buffer) {
            Ok(count) if count > 0 => {}
            Ok(_) => return StreamResult::Closed,
            Err(sys::Errno::EINTR) => {}
            Err(sys::Errno::EAGAIN) => return StreamResult::Open,
            Err(_) => return StreamResult::Failed,
        }
    }
}

/// Reads the optional fixed-size direct-child launch report.
///
/// The reader closes when this returns, as the C agent closed it after reading.
fn read_launch_failure(descriptor: FileDescriptor) -> Result<Option<(i32, i32)>, Errno> {
    let mut bytes = [0u8; 8];
    let mut length = 0;
    while length < bytes.len() {
        match descriptor.read(&mut bytes[length..]) {
            Ok(count) if count > 0 => length += count,
            Ok(_) => break,
            Err(Errno::EINTR) => {}
            Err(error) => return Err(error),
        }
    }
    match length {
        0 => Ok(None),
        8 => Ok(Some((
            i32::from_ne_bytes(bytes[..4].try_into().expect("four bytes")),
            i32::from_ne_bytes(bytes[4..].try_into().expect("four bytes")),
        ))),
        _ => Err(Errno::EPROTO),
    }
}

/// Maximum concurrent sandbox workloads multiplexed over a single control session.
pub(crate) const MAX_CONCURRENT_WORKLOADS: usize = 16;

/// One active sandbox workload tracked by the multiplexed event loop.
pub(crate) struct ActiveWorkload {
    /// Request identifier correlating frames with this workload.
    pub(crate) request_id: u64,
    /// Child process (leads its own session or process group).
    pub(crate) child: ProcessId,
    /// Monotonic start instant for optional timeout enforcement.
    started: Instant,
    /// Timeout in milliseconds (`0` disables timeout).
    timeout_ms: u32,
    /// True if stdout/stderr use unbounded streaming (no 1 MiB cutoff).
    streaming: bool,
    /// Total output bytes emitted so far.
    output_bytes: usize,
    /// True when the child uses a Linux kernel PTY master for stdin+stdout.
    is_pty: bool,
    /// Writable stdin pipe end (non-PTY workloads) or `None` after EOF.
    stdin_writer: Option<FileDescriptor>,
    /// PTY master descriptor (PTY workloads), used for read, write, and `TIOCSWINSZ`.
    pty_master: Option<FileDescriptor>,
    /// Non-PTY stdout reader pipe.
    stdout_pipe: Option<FileDescriptor>,
    /// Non-PTY stderr reader pipe.
    stderr_pipe: Option<FileDescriptor>,
    /// First observed wait status.
    wait_status: Option<ChildStatus>,
    /// Terminal flags.
    timed_out: bool,
    output_limited: bool,
    cancelled: bool,
}

impl ActiveWorkload {
    /// Launches a sandbox workload with a per-request barrier FIFO and either a stdin pipe
    /// or a Linux kernel PTY.
    pub(crate) fn spawn_sandbox(
        system: &mut impl System,
        session: &mut Session,
        config: &AgentConfig,
        request_id: u64,
        execution: &GuestExecPayload,
    ) -> Result<Option<Self>, Errno> {
        if let Err(failure) = validate_launch_environment(system, config, execution) {
            match failure {
                EnvironmentFailure::Child(error, diagnostic) => {
                    let message = with_description(diagnostic, error);
                    session.send_app(APP_STDERR, request_id, 0, &message)?;
                    session.send_app(APP_EXIT, request_id, 125, b"exit")?;
                    return Ok(None);
                }
                EnvironmentFailure::Launch(error) => {
                    super::diagnostics::error(system, "exec-launch", error as i32);
                    session.send_error(request_id, 125, LAUNCH_FAILED)?;
                    return Ok(None);
                }
            }
        }

        let barrier_path = sandbox_barrier_path(&system.paths().barrier, request_id);
        if create_barrier_at(&barrier_path).is_err() {
            session.send_error(request_id, 125, LAUNCH_FAILED)?;
            return Ok(None);
        }

        let config_fd = match exec_config::create(execution, false) {
            Ok(fd) => fd,
            Err(_) => {
                unlink_barrier_at(&barrier_path);
                session.send_error(request_id, 125, LAUNCH_FAILED)?;
                return Ok(None);
            }
        };

        let is_pty = execution.tty;
        let launched = if is_pty {
            let uid = super::launch::parse_uid_or_default(config.uid.as_bytes());
            let gid = super::launch::parse_uid_or_default(config.gid.as_bytes());
            let (master, slave) = match sys::open_pty(80, 24, uid, gid) {
                Ok(pair) => pair,
                Err(_) => {
                    unlink_barrier_at(&barrier_path);
                    session.send_error(request_id, 125, LAUNCH_FAILED)?;
                    return Ok(None);
                }
            };
            let (dummy_r, dummy_w) = match sys::create_pipe() {
                Ok(pair) => pair,
                Err(_) => {
                    unlink_barrier_at(&barrier_path);
                    session.send_error(request_id, 125, LAUNCH_FAILED)?;
                    return Ok(None);
                }
            };
            let child = system.spawn(SpawnRequest {
                config,
                execution,
                config_fd: &config_fd,
                stdout_pipe: (&dummy_r, &dummy_w),
                stderr_pipe: (&dummy_r, &dummy_w),
                launch_pipe: None,
                barrier_override: Some(&barrier_path),
                stdin_pipe: None,
                pty: Some((&master, &slave)),
            });
            drop(slave);
            drop(dummy_r);
            drop(dummy_w);
            child.map(|child| (child, Some(master), None, None, None))
        } else {
            let (stdin_r, stdin_w) = match sys::create_pipe() {
                Ok(pair) => pair,
                Err(_) => {
                    unlink_barrier_at(&barrier_path);
                    session.send_error(request_id, 125, LAUNCH_FAILED)?;
                    return Ok(None);
                }
            };
            let (stdout_r, stdout_w) = match sys::create_pipe() {
                Ok(pair) => pair,
                Err(_) => {
                    unlink_barrier_at(&barrier_path);
                    session.send_error(request_id, 125, LAUNCH_FAILED)?;
                    return Ok(None);
                }
            };
            let (stderr_r, stderr_w) = match sys::create_pipe() {
                Ok(pair) => pair,
                Err(_) => {
                    unlink_barrier_at(&barrier_path);
                    session.send_error(request_id, 125, LAUNCH_FAILED)?;
                    return Ok(None);
                }
            };
            let child = system.spawn(SpawnRequest {
                config,
                execution,
                config_fd: &config_fd,
                stdout_pipe: (&stdout_r, &stdout_w),
                stderr_pipe: (&stderr_r, &stderr_w),
                launch_pipe: None,
                barrier_override: Some(&barrier_path),
                stdin_pipe: Some((&stdin_r, &stdin_w)),
                pty: None,
            });
            drop(stdin_r);
            drop(stdout_w);
            drop(stderr_w);
            child.map(|child| (child, None, Some(stdin_w), Some(stdout_r), Some(stderr_r)))
        };

        let Ok((child, pty_master, stdin_writer, stdout_pipe, stderr_pipe)) = launched else {
            unlink_barrier_at(&barrier_path);
            session.send_error(request_id, 125, LAUNCH_FAILED)?;
            return Ok(None);
        };

        let mut launch_failed = false;
        if let Some(ref master) = pty_master {
            launch_failed |= tty::make_nonblocking(master).is_err();
        }
        if let Some(ref stdin_w) = stdin_writer {
            launch_failed |= tty::make_nonblocking(stdin_w).is_err();
        }
        if let Some(ref out) = stdout_pipe {
            launch_failed |= tty::make_nonblocking(out).is_err();
        }
        if let Some(ref err) = stderr_pipe {
            launch_failed |= tty::make_nonblocking(err).is_err();
        }
        if !launch_failed {
            launch_failed = cgroup::write_container_pid(system, child).is_err()
                || release_barrier_at(system, &barrier_path, child).is_err();
        }
        unlink_barrier_at(&barrier_path);
        if launch_failed {
            cgroup::terminate(system, false, child);
            let _ = sys::wait(child);
            session.send_error(request_id, 125, LAUNCH_FAILED)?;
            return Ok(None);
        }

        Ok(Some(Self {
            request_id,
            child,
            started: Instant::now(),
            timeout_ms: execution.timeout_ms,
            streaming: execution.streaming || execution.tty,
            output_bytes: 0,
            is_pty,
            stdin_writer,
            pty_master,
            stdout_pipe,
            stderr_pipe,
            wait_status: None,
            timed_out: false,
            output_limited: false,
            cancelled: false,
        }))
    }

    /// Writes `data` to the workload's stdin pipe or PTY master without blocking siblings.
    ///
    /// Retries `EINTR` and up to 50 × 1 ms on `EAGAIN`; drops `stdin_writer` on `EPIPE`/error.
    pub(crate) fn write_stdin(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let Some(ref fd) = self.pty_master.as_ref().or(self.stdin_writer.as_ref()) else {
            return;
        };
        let is_pipe = self.pty_master.is_none();
        let mut remaining = data;
        let mut eagain_retries = 0u32;
        while !remaining.is_empty() {
            match fd.write(remaining) {
                Ok(0) => {
                    if is_pipe {
                        self.stdin_writer = None;
                    }
                    return;
                }
                Ok(n) => {
                    remaining = &remaining[n..];
                    eagain_retries = 0;
                }
                Err(Errno::EINTR) => {}
                Err(Errno::EAGAIN) if eagain_retries < 50 => {
                    eagain_retries += 1;
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(_) => {
                    if is_pipe {
                        self.stdin_writer = None;
                    }
                    return;
                }
            }
        }
    }

    /// Closes stdin pipe writer for non-PTY workloads (leaves PTY master open).
    pub(crate) fn close_stdin(&mut self) {
        if !self.is_pty {
            self.stdin_writer = None;
        }
    }

    /// Resizes the workload's PTY window if it is running under a PTY.
    pub(crate) fn resize(&self, cols: u16, rows: u16) {
        if let Some(ref master) = self.pty_master {
            let _ = sys::set_window_size(master, cols, rows);
        }
    }

    /// Requests cancellation of this workload alone.
    pub(crate) fn cancel(&mut self, system: &mut impl System) {
        if self.wait_status.is_none() && !self.cancelled {
            self.cancelled = true;
            cgroup::terminate(system, false, self.child);
        }
    }

    /// Forces termination and blocks briefly to reap this workload.
    pub(crate) fn terminate_and_reap(&mut self, system: &mut impl System) {
        if self.wait_status.is_none() {
            cgroup::terminate(system, false, self.child);
            if let Some(status) = sys::wait(self.child) {
                self.wait_status = Some(status);
            }
        }
        self.stdin_writer = None;
        self.pty_master = None;
        self.stdout_pipe = None;
        self.stderr_pipe = None;
    }

    /// Appends open readable descriptors to `out` for the shared `poll_fds` call.
    pub(crate) fn poll_targets<'a>(
        &'a self,
        out: &mut Vec<&'a FileDescriptor>,
    ) -> (Option<usize>, Option<usize>, Option<usize>) {
        let pty_idx = self.pty_master.as_ref().map(|fd| {
            let idx = out.len();
            out.push(fd);
            idx
        });
        let out_idx = self.stdout_pipe.as_ref().map(|fd| {
            let idx = out.len();
            out.push(fd);
            idx
        });
        let err_idx = self.stderr_pipe.as_ref().map(|fd| {
            let idx = out.len();
            out.push(fd);
            idx
        });
        (pty_idx, out_idx, err_idx)
    }

    /// Drains ready descriptors, checks timeout, and returns `true` when finished and reported.
    pub(crate) fn service(
        &mut self,
        system: &mut impl System,
        session: &mut Session,
        ready: &[bool],
        indices: (Option<usize>, Option<usize>, Option<usize>),
    ) -> Result<bool, Errno> {
        let exited = self.wait_status.is_some();
        let (pty_idx, out_idx, err_idx) = indices;
        if let Some(idx) = pty_idx
            && (exited || ready.get(idx).copied().unwrap_or(false))
            && let Some(ref master) = self.pty_master
        {
            match stream_fd(
                session,
                self.request_id,
                master,
                APP_STDOUT,
                &mut self.output_bytes,
                self.streaming,
                true,
            ) {
                StreamResult::Open if exited => {
                    // Drained all buffered PTY bytes after child exit; close master now.
                    self.pty_master = None;
                }
                StreamResult::Open => {}
                StreamResult::Closed | StreamResult::Failed => {
                    self.pty_master = None;
                }
                StreamResult::Limited => {
                    self.output_limited = true;
                    cgroup::terminate(system, false, self.child);
                }
            }
        }
        if let Some(idx) = out_idx
            && (exited || ready.get(idx).copied().unwrap_or(false))
            && let Some(ref out) = self.stdout_pipe
        {
            match stream_fd(
                session,
                self.request_id,
                out,
                APP_STDOUT,
                &mut self.output_bytes,
                self.streaming,
                false,
            ) {
                StreamResult::Open => {}
                StreamResult::Closed => self.stdout_pipe = None,
                StreamResult::Limited => {
                    self.output_limited = true;
                    cgroup::terminate(system, false, self.child);
                }
                StreamResult::Failed => {
                    cgroup::terminate(system, false, self.child);
                }
            }
        }
        if let Some(idx) = err_idx
            && (exited || ready.get(idx).copied().unwrap_or(false))
            && let Some(ref err) = self.stderr_pipe
        {
            match stream_fd(
                session,
                self.request_id,
                err,
                APP_STDERR,
                &mut self.output_bytes,
                self.streaming,
                false,
            ) {
                StreamResult::Open => {}
                StreamResult::Closed => self.stderr_pipe = None,
                StreamResult::Limited => {
                    self.output_limited = true;
                    cgroup::terminate(system, false, self.child);
                }
                StreamResult::Failed => {
                    cgroup::terminate(system, false, self.child);
                }
            }
        }

        if self.wait_status.is_none()
            && self.timeout_ms != 0
            && self.started.elapsed() >= Duration::from_millis(u64::from(self.timeout_ms))
        {
            self.timed_out = true;
            cgroup::terminate(system, false, self.child);
        }
        if (self.timed_out || self.output_limited || self.cancelled)
            && self.wait_status.is_none()
            && let Some(status) = sys::wait(self.child)
        {
            self.wait_status = Some(status);
        }
        let all_closed =
            self.pty_master.is_none() && self.stdout_pipe.is_none() && self.stderr_pipe.is_none();
        if self.wait_status.is_some() && all_closed {
            self.send_exit(session)?;
            return Ok(true);
        }
        Ok(false)
    }

    fn send_exit(&self, session: &mut Session) -> Result<(), Errno> {
        if self.cancelled {
            session.send_app(
                APP_EXIT,
                self.request_id,
                128 + sys::Signal::SIGKILL as i32,
                b"cancelled",
            )
        } else if self.timed_out {
            session.send_app(APP_EXIT, self.request_id, 124, b"timeout")
        } else if self.output_limited {
            session.send_app(APP_EXIT, self.request_id, 125, b"output-limit")
        } else {
            match self.wait_status {
                Some(ChildStatus::Exited(status)) => {
                    session.send_app(APP_EXIT, self.request_id, status, b"exit")
                }
                Some(ChildStatus::Signaled(signal)) => {
                    session.send_app(APP_EXIT, self.request_id, 128 + signal, b"signal")
                }
                Some(ChildStatus::Other) | None => {
                    session.send_app(APP_EXIT, self.request_id, 125, b"failed")
                }
            }
        }
    }
}

/// Reaps all exited children in one non-blocking pass and records each against its matching
/// active workload so no sibling exit status is ever dropped.
pub(crate) fn reap_active(workloads: &mut [ActiveWorkload]) {
    while let Some(observed) = sys::reap_any_nonblocking() {
        for wl in workloads.iter_mut() {
            if wl.child == observed.process && wl.wait_status.is_none() {
                wl.wait_status = Some(observed.status);
                break;
            }
        }
    }
}

/// Reads and forwards available bytes from `descriptor`.
/// On Linux, PTY masters signal slave hangup via `Err(Errno::EIO)` as well as `Ok(0)`.
fn stream_fd(
    session: &mut Session,
    request_id: u64,
    descriptor: &FileDescriptor,
    kind: u8,
    output_bytes: &mut usize,
    streaming: bool,
    is_pty: bool,
) -> StreamResult {
    let mut buffer = [0u8; OUTPUT_CHUNK_BYTES];
    loop {
        match descriptor.read(&mut buffer) {
            Ok(count) if count > 0 => {
                if !streaming && *output_bytes > protocol::MAX_OUTPUT_BYTES - count {
                    return StreamResult::Limited;
                }
                *output_bytes = output_bytes.saturating_add(count);
                if session
                    .send_app(kind, request_id, 0, &buffer[..count])
                    .is_err()
                {
                    return StreamResult::Failed;
                }
            }
            Ok(_) => return StreamResult::Closed,
            Err(sys::Errno::EINTR) => {}
            Err(sys::Errno::EAGAIN) => return StreamResult::Open,
            Err(sys::Errno::EIO) if is_pty => return StreamResult::Closed,
            Err(_) => return StreamResult::Failed,
        }
    }
}

/// Derives a unique barrier FIFO path per sandbox workload request.
fn sandbox_barrier_path(base: &Path, request_id: u64) -> PathBuf {
    let name = base
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "managed-container-start".to_owned());
    base.with_file_name(format!("{name}-{request_id:016x}"))
}

/// Creates a fresh launch-barrier FIFO at `path`.
fn create_barrier_at(path: &Path) -> Result<(), Errno> {
    unlink_barrier_at(path);
    let c_path = path_c_string(path)?;
    sys::create_fifo(&c_path, Mode::from_bits_retain(0o600))
}

/// Best-effort removes the launch-barrier FIFO at `path`.
fn unlink_barrier_at(path: &Path) {
    if let Ok(c_path) = path_c_string(path) {
        let _ = sys::unlink(&c_path);
    }
}

/// Opens and releases the sandbox barrier at `path`, bounded by child exit and retry count.
fn release_barrier_at(
    system: &mut impl System,
    path: &Path,
    child: ProcessId,
) -> Result<(), Errno> {
    let c_path = path_c_string(path)?;
    for _ in 0..BARRIER_ATTEMPTS {
        match sys::open(
            &c_path,
            OpenFlags::O_WRONLY | OpenFlags::O_CLOEXEC | OpenFlags::O_NONBLOCK,
            Mode::empty(),
        ) {
            Ok(descriptor) => return write_barrier(system, &descriptor),
            Err(Errno::ENXIO | Errno::EINTR) => {}
            Err(error) => return Err(error),
        }
        match sys::has_exited(child) {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(Errno::EINTR) => continue,
            Err(error) => return Err(error),
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Err(Errno::ETIMEDOUT)
}

/// Creates a fresh launch-barrier FIFO after removing a stale entry.
fn create_barrier(system: &impl System) -> Result<(), Errno> {
    create_barrier_at(&system.paths().barrier)
}

/// Best-effort removes the launch-barrier FIFO.
fn unlink_barrier(system: &impl System) {
    unlink_barrier_at(&system.paths().barrier);
}

/// Opens and releases the sandbox barrier, bounded by child exit and retry count.
fn release_barrier(system: &mut impl System, child: ProcessId) -> Result<(), Errno> {
    let path = system.paths().barrier.clone();
    release_barrier_at(system, &path, child)
}

/// Writes the barrier with SIGPIPE temporarily ignored and exactly restored.
fn write_barrier(system: &mut impl System, descriptor: &FileDescriptor) -> Result<(), Errno> {
    sys::with_sigpipe_ignored(|| system.write_barrier(descriptor, b"start\n"))
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    use std::process::Command;
    use std::thread;

    use super::super::seam::{Paths, TestSystem};
    use super::*;

    fn system() -> (tempfile::TempDir, TestSystem) {
        let temporary = tempfile::tempdir().unwrap();
        let paths = Paths {
            barrier: temporary.path().join("managed-container-start"),
            ..Paths::default()
        };
        (temporary, TestSystem::new(paths))
    }

    #[test]
    fn parent_barrier_release_is_bounded_without_a_child_reader() {
        let _process = super::super::PROCESS_TEST_LOCK.lock().unwrap();
        let (_temporary, mut system) = system();
        create_barrier(&system).unwrap();
        let mut child = Command::new("/bin/true").spawn().unwrap();
        let process = ProcessId::from_child(&child);
        release_barrier(&mut system, process).unwrap();
        assert!(child.wait().unwrap().success());
    }

    #[test]
    fn parent_barrier_release_handles_a_reader_closing_during_write() {
        let _process = super::super::PROCESS_TEST_LOCK.lock().unwrap();
        let (_temporary, mut system) = system();
        create_barrier(&system).unwrap();
        let path = path_c_string(&system.paths.barrier).unwrap();
        let reader = sys::open(
            &path,
            OpenFlags::O_RDONLY | OpenFlags::O_CLOEXEC | OpenFlags::O_NONBLOCK,
            Mode::empty(),
        )
        .unwrap();
        system.close_barrier_reader = Some(reader);
        system.fail_barrier_write = Some(Errno::EPIPE);
        let mut child = Command::new("/bin/sleep").arg("5").spawn().unwrap();
        let error = release_barrier(&mut system, ProcessId::from_child(&child)).unwrap_err();
        assert_eq!(error, Errno::EPIPE);
        child.kill().unwrap();
        let _ = child.wait();
    }

    #[test]
    fn parent_barrier_release_preserves_a_live_child_start() {
        let _process = super::super::PROCESS_TEST_LOCK.lock().unwrap();
        let (_temporary, mut system) = system();
        create_barrier(&system).unwrap();
        let path = system.paths.barrier.clone();
        let reader = thread::spawn(move || {
            let mut fifo = std::fs::OpenOptions::new().read(true).open(path).unwrap();
            let mut message = [0u8; 6];
            fifo.read_exact(&mut message).unwrap();
            message
        });
        let mut child = Command::new("/bin/sleep").arg("5").spawn().unwrap();
        release_barrier(&mut system, ProcessId::from_child(&child)).unwrap();
        assert_eq!(reader.join().unwrap(), *b"start\n");
        child.kill().unwrap();
        let _ = child.wait();
    }

    #[test]
    fn write_barrier_restores_the_sigpipe_disposition() {
        let _process = super::super::PROCESS_TEST_LOCK.lock().unwrap();
        let (_temporary, mut system) = system();
        let (left, right) = UnixStream::pair().unwrap();
        let writer = FileDescriptor::from_owned(left.into());
        let reader = FileDescriptor::from_owned(right.into());
        system.close_barrier_reader = Some(reader);
        system.fail_barrier_write = Some(Errno::EPIPE);
        let before = sys::sigpipe_disposition().unwrap();
        assert_eq!(
            write_barrier(&mut system, &writer).unwrap_err(),
            Errno::EPIPE
        );
        let after = sys::sigpipe_disposition().unwrap();
        assert_eq!(before, after);
    }

    #[test]
    fn environment_failures_stop_direct_and_sandbox_launches_before_exec() {
        let config = |direct| AgentConfig {
            rootfs: CString::new(if direct { "-" } else { "/rootfs" }).unwrap(),
            hostname: c"test".to_owned(),
            uid: c"1000".to_owned(),
            gid: c"1000".to_owned(),
            user: c"workload".to_owned(),
            home: c"/home/workload".to_owned(),
            direct,
        };
        let execution = GuestExecPayload {
            timeout_ms: 0,
            argv: vec![b"/bin/true".to_vec()],
            cwd: None,
            environment: None,
            inherit_default_env: false,
            tty: false,
            streaming: false,
        };
        for (direct, variable, diagnostic) in [
            (
                true,
                b"HOME".as_slice(),
                b"cannot configure workload environment".as_slice(),
            ),
            (
                false,
                b"NVX_EXEC_CONFIG_FD".as_slice(),
                b"cannot export execution configuration".as_slice(),
            ),
        ] {
            let mut system = TestSystem::new(Paths::default());
            system.fail_environment = Some(variable.to_vec());
            let failure =
                validate_launch_environment(&mut system, &config(direct), &execution).unwrap_err();
            let EnvironmentFailure::Child(error, message) = failure else {
                panic!("expected a child environment failure");
            };
            assert_eq!(error, Errno::ENOMEM);
            assert!(
                message
                    .windows(diagnostic.len())
                    .any(|part| part == diagnostic),
                "{message:?}"
            );
            assert!(system.execs.is_empty());
        }

        let mut system = TestSystem::new(Paths::default());
        system.fail_environment = Some(b"PWD".to_vec());
        let failure =
            validate_launch_environment(&mut system, &config(true), &execution).unwrap_err();
        assert!(matches!(failure, EnvironmentFailure::Launch(Errno::ENOMEM)));
        assert!(system.execs.is_empty());
    }

    #[test]
    fn pty_pair_supports_window_resize_and_fast_exit_drain() {
        use std::io::Read;

        use crate::protocol::{OUTER_DATA, OUTER_HEADER_LEN, decode_app, decode_outer_header};

        let Ok((master, slave)) = sys::open_pty(80, 24, 0, 0) else {
            return;
        };
        sys::set_window_size(&master, 132, 43).unwrap();
        assert_eq!(sys::get_window_size(&slave).unwrap(), (132, 43));

        // Write buffered output, close slave (simulating fast exit), and verify `service()`
        // drains every byte even when `ready[pty_idx]` is `false` and `wait_status` is `Some`.
        slave.write_all(b"FAST_PTY_DRAIN_OK\n").unwrap();
        drop(slave);
        tty::make_nonblocking(&master).unwrap();

        let (mut host, guest) = UnixStream::pair().unwrap();
        let mut session = Session::new(FileDescriptor::from_owned(guest.into()));
        let mut system = TestSystem::new(Paths::default());
        let child = Command::new("/bin/true").spawn().unwrap();
        let mut wl = ActiveWorkload {
            request_id: 77,
            child: ProcessId::from_child(&child),
            started: Instant::now(),
            timeout_ms: 0,
            streaming: true,
            output_bytes: 0,
            is_pty: true,
            stdin_writer: None,
            pty_master: Some(master),
            stdout_pipe: None,
            stderr_pipe: None,
            wait_status: Some(ChildStatus::Exited(0)),
            timed_out: false,
            output_limited: false,
            cancelled: false,
        };
        // Note: `ready` is `[false]` deliberately to test the fast-exit drain path.
        let done = wl
            .service(&mut system, &mut session, &[false], (Some(0), None, None))
            .unwrap();
        assert!(done);
        drop(session);

        let mut raw = Vec::new();
        host.read_to_end(&mut raw).unwrap();
        let mut cursor = raw.as_slice();
        let mut got_out = Vec::new();
        let mut got_exit = false;
        while cursor.len() >= OUTER_HEADER_LEN {
            let hdr = decode_outer_header(cursor[..OUTER_HEADER_LEN].try_into().unwrap()).unwrap();
            assert_eq!(hdr.record_type, OUTER_DATA);
            let frame =
                decode_app(&cursor[OUTER_HEADER_LEN..OUTER_HEADER_LEN + hdr.length]).unwrap();
            if frame.kind == APP_STDOUT {
                got_out.extend_from_slice(frame.payload);
            } else if frame.kind == APP_EXIT {
                got_exit = true;
            }
            cursor = &cursor[OUTER_HEADER_LEN + hdr.length..];
        }
        assert_eq!(String::from_utf8_lossy(&got_out), "FAST_PTY_DRAIN_OK\r\n");
        assert!(got_exit);
        let mut child = child;
        let _ = child.wait();
    }
}
