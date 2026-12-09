// SPDX-FileCopyrightText: Szilárd Hajba
// SPDX-License-Identifier: MPL-2.0

//! Run an external tool (ffprobe, ffmpeg, pdfinfo, pdftoppm, pdftotext) on untrusted input.
//!
//! [`run_tool`] is the only way these tools are started. Each run:
//! - starts from an empty environment plus [`ENV_ALLOWLIST`], so `SECRET_KEY`,
//!   `BASE_PASSWORD` and everything else stay out of the child;
//! - gets a null stdin;
//! - runs under util-linux `prlimit` with an address-space and a CPU limit, and is
//!   **refused** when `prlimit` is missing unless [`UNLIMITED_TOOLS_ENV`]`=1`;
//! - runs in its own process group, which the watchdog kills whole at a wall-clock deadline
//!   (and sweeps after a normal exit), so a forked grandchild cannot outlive the run;
//! - has its stdout and stderr capped at [`ToolLimits::output_cap`] each.
//!
//! Blocking: it spawns a process and waits. Callers on the async runtime put it on the
//! worker pool.

use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use crate::prelude::*;

/// Set to exactly `1` to let tools run without resource limits when `prlimit` is missing.
/// Dev/test escape hatch; production images ship `prlimit`.
pub const UNLIMITED_TOOLS_ENV: &str = "ALLOW_UNLIMITED_TOOLS";

/// The only variables a tool inherits from the server, passed through when set.
pub const ENV_ALLOWLIST: [&str; 2] = ["PATH", "LANG"];

/// How often the watchdog rechecks a child that has closed stdout but not yet exited.
const EXIT_POLL: Duration = Duration::from_millis(50);

const MIB: usize = 1 << 20;
const GIB: u64 = 1 << 30;

/// Resource limits for one tool run.
///
/// `as_bytes` limits *virtual* address space, which counts reserved-but-unused mappings:
/// every thread's stack and glibc's per-thread malloc arenas (64 MiB each). Multithreaded
/// ffmpeg therefore needs far more than its resident size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToolLimits {
	/// Wall clock before the watchdog kills the child; the run then fails with
	/// [`Error::Timeout`].
	pub timeout: Duration,
	/// `prlimit --cpu`: CPU seconds, summed over all of the child's threads.
	pub cpu_secs: u64,
	/// `prlimit --as`: address-space bytes.
	pub as_bytes: u64,
	/// Bytes kept per stream. stdout past it kills the child and sets
	/// [`Output::truncated`]; stderr past it is read and discarded, so a chatty ffmpeg
	/// progress log neither blocks nor kills the child.
	pub output_cap: usize,
}

impl ToolLimits {
	/// `ffprobe`, `pdfinfo`: metadata only.
	pub const PROBE: Self = Self {
		timeout: Duration::from_secs(30),
		cpu_secs: 30,
		as_bytes: 2 * GIB,
		output_cap: 4 * MIB,
	};
	/// `pdftotext`. Callers lower `output_cap` for their character budget.
	pub const PDFTOTEXT: Self = Self {
		timeout: Duration::from_secs(30),
		cpu_secs: 30,
		as_bytes: GIB,
		output_cap: 16 * MIB,
	};
	/// `pdftoppm` rendering one thumbnail page.
	pub const PDF_RENDER: Self =
		Self { timeout: Duration::from_mins(1), cpu_secs: 60, as_bytes: GIB, output_cap: MIB };
	/// `ffmpeg` extracting one frame.
	pub const FFMPEG_FRAME: Self =
		Self { timeout: Duration::from_mins(1), cpu_secs: 240, as_bytes: 4 * GIB, output_cap: MIB };
	/// `ffmpeg` transcoding video or extracting audio.
	// fixed ceiling, not scaled by media duration — a video needing more than 2h
	// of wall clock fails; derive the timeout from the probed duration if that bites.
	pub const FFMPEG_TRANSCODE: Self = Self {
		timeout: Duration::from_hours(2),
		cpu_secs: 8 * 3600,
		as_bytes: 8 * GIB,
		output_cap: MIB,
	};
}

/// What a tool run produced.
#[derive(Debug)]
pub struct Output {
	/// The child's exit status. After a cap kill (`truncated`) it is the kill's.
	pub status: ExitStatus,
	/// At most `output_cap` bytes.
	pub stdout: Vec<u8>,
	/// The first `output_cap` bytes; the rest was discarded.
	pub stderr: Vec<u8>,
	/// stdout passed `output_cap`: the child was killed and `stdout` is a prefix.
	pub truncated: bool,
	/// stdout was read to EOF but the child would not exit by the deadline, so it was killed:
	/// `stdout` is whole, `status` is the kill's.
	pub overstayed: bool,
}

impl Output {
	/// Exited 0, or was killed only after stdout reached EOF (stdout is whole).
	pub fn stdout_ok(&self) -> bool {
		self.status.success() || self.overstayed
	}
}

/// Whether util-linux `prlimit` can be started, probed once per process.
fn prlimit_available() -> bool {
	static AVAILABLE: OnceLock<bool> = OnceLock::new();
	*AVAILABLE.get_or_init(|| {
		let ok = Command::new("prlimit")
			.env_clear()
			.envs(allowed_env())
			.arg("--version")
			.stdin(Stdio::null())
			.stdout(Stdio::null())
			.stderr(Stdio::null())
			.status()
			.is_ok_and(|s| s.success());
		if !ok {
			warn!(
				"prlimit is not available; external tools are refused unless {UNLIMITED_TOOLS_ENV}=1"
			);
		}
		ok
	})
}

fn unlimited_opt_out() -> bool {
	std::env::var(UNLIMITED_TOOLS_ENV).as_deref() == Ok("1")
}

/// Whether [`run_tool`] would run anything at all: `prlimit` is present, or the opt-out is
/// set. Callers that advertise a tool-backed feature gate on this.
pub fn tools_runnable() -> bool {
	prlimit_available() || unlimited_opt_out()
}

fn allowed_env() -> impl Iterator<Item = (&'static str, OsString)> {
	ENV_ALLOWLIST.into_iter().filter_map(|k| std::env::var_os(k).map(|v| (k, v)))
}

/// Build the contained command. The probe result and the opt-out are parameters so the
/// refusal can be tested without uninstalling `prlimit`.
fn command(
	program: &str,
	args: &[&OsStr],
	limits: &ToolLimits,
	prlimit: bool,
	opt_out: bool,
) -> ClResult<Command> {
	// `prlimit` execs the tool, so the watchdog's kill still lands on it.
	let mut cmd = if prlimit {
		let mut cmd = Command::new("prlimit");
		cmd.arg(format!("--as={}", limits.as_bytes))
			.arg(format!("--cpu={}", limits.cpu_secs))
			.args(["--", program]);
		cmd
	} else if opt_out {
		Command::new(program)
	} else {
		return Err(Error::ServiceUnavailable(format!(
			"prlimit is not available; refusing to run {program} without resource limits \
			 (set {UNLIMITED_TOOLS_ENV}=1 to allow)"
		)));
	};
	// With PATH set on the command, std resolves `program` against the child's PATH.
	cmd.process_group(0)
		.env_clear()
		.envs(allowed_env())
		.args(args)
		.stdin(Stdio::null())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped());
	Ok(cmd)
}

/// Run `program` with `args` under `limits`; see the module docs for what is enforced.
///
/// - `prlimit` missing and no opt-out: [`Error::ServiceUnavailable`].
/// - The tool fails to start: [`Error::Internal`].
/// - The deadline passes before stdout reaches EOF: [`Error::Timeout`], the child killed.
/// - stdout reached EOF but the child would not exit by the deadline: killed, and `Ok` with
///   [`Output::overstayed`] set.
/// - stdout past `output_cap`: `Ok` with [`Output::truncated`] set.
/// - Otherwise `Ok`, whatever the exit status; the caller judges `status`.
pub fn run_tool(program: &str, args: &[&OsStr], limits: &ToolLimits) -> ClResult<Output> {
	run(command(program, args, limits, prlimit_available(), unlimited_opt_out())?, program, limits)
}

/// SIGKILL the child's whole process group (it leads one, see [`command`]).
fn kill_group(child: &Child) {
	let pid = rustix::process::Pid::from_child(child);
	let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
}

/// Whether the child has exited, without reaping it: the zombie keeps its pid (and so the
/// group's pgid) reserved until `wait()`. An error counts as exited.
fn exited(child: &Child) -> bool {
	use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
	let opts = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
	!matches!(waitid(WaitId::Pid(Pid::from_child(child)), opts), Ok(None))
}

fn run(mut cmd: Command, program: &str, limits: &ToolLimits) -> ClResult<Output> {
	let mut child = cmd
		.spawn()
		.map_err(|e| Error::Internal(format!("{program} failed to start: {e}")))?;
	let stdout = child
		.stdout
		.take()
		.ok_or_else(|| Error::Internal(format!("{program} stdout")))?;
	let mut stderr = child
		.stderr
		.take()
		.ok_or_else(|| Error::Internal(format!("{program} stderr")))?;
	let cap = limits.output_cap;

	// Drained concurrently with stdout, so neither pipe can fill and block the child.
	let stderr_reader = std::thread::spawn(move || -> io::Result<Vec<u8>> {
		let mut buf = Vec::new();
		stderr.by_ref().take(cap as u64).read_to_end(&mut buf)?;
		io::copy(&mut stderr, &mut io::sink())?;
		Ok(buf)
	});

	// The watchdog *owns* the child, so killing it needs no shared lock. The channel is the
	// only signal it takes: a timeout fires the kill (`timed_out`), a send asks for one, and a
	// disconnect means stdout was read to EOF; a kill at the deadline after that sets
	// `overstayed`, not `timed_out`, since the output is whole.
	//
	// The deadline is absolute and no branch escapes it: EOF on stdout is not proof of exit,
	// and a child that hangs after writing would otherwise block `wait()` forever, holding a
	// worker-pool thread.
	let deadline = Instant::now() + limits.timeout;
	let (tx, rx) = mpsc::channel::<()>();
	let timed_out = Arc::new(AtomicBool::new(false));
	let overstayed = Arc::new(AtomicBool::new(false));
	let watchdog = {
		let timed_out = Arc::clone(&timed_out);
		let overstayed = Arc::clone(&overstayed);
		let timeout = limits.timeout;
		std::thread::spawn(move || {
			match rx.recv_timeout(timeout) {
				Err(RecvTimeoutError::Timeout) => timed_out.store(true, Ordering::Relaxed),
				Ok(()) => {}
				Err(RecvTimeoutError::Disconnected) => {
					while !exited(&child) {
						if Instant::now() >= deadline {
							overstayed.store(true, Ordering::Relaxed);
							break;
						}
						std::thread::sleep(EXIT_POLL);
					}
				}
			}
			// Always, after a clean exit too: a grandchild still holding stderr open would hang
			// the stderr reader past the deadline. The leader stays unreaped (a zombie) until
			// the `wait()` below, so its pgid cannot be reused before the group kill.
			kill_group(&child);
			child.wait()
		})
	};

	let mut buf = Vec::new();
	// One byte past the cap, so "cap hit" and "whole output, then EOF" are distinguishable.
	let mut limited = stdout.take(cap as u64 + 1);
	let read = limited.read_to_end(&mut buf);
	// Closes the read end, so a child still writing gets EPIPE rather than blocking.
	drop(limited);
	let truncated = matches!(read, Ok(n) if n > cap);
	// Asked for on a read error too: returning it while the watchdog still holds the child
	// would leave the child alive for the whole timeout.
	if truncated || read.is_err() {
		let _ = tx.send(());
	} else {
		drop(tx);
	}
	let status = watchdog
		.join()
		.map_err(|_| Error::Internal(format!("{program} watchdog panicked")))?
		.map_err(|e| Error::Internal(format!("{program} wait failed: {e}")))?;
	let stderr = stderr_reader
		.join()
		.map_err(|_| Error::Internal(format!("{program} stderr reader panicked")))??;
	read?;

	// Checked before the timeout: what was read is a valid prefix, and the kill was ours.
	if truncated {
		buf.truncate(cap);
		return Ok(Output { status, stdout: buf, stderr, truncated: true, overstayed: false });
	}
	if timed_out.load(Ordering::Relaxed) {
		warn!("{program} killed after {:?}", limits.timeout);
		return Err(Error::Timeout);
	}
	let overstayed = overstayed.load(Ordering::Relaxed);
	if overstayed {
		warn!("{program} killed after {:?}: it closed stdout but would not exit", limits.timeout);
	}
	Ok(Output { status, stdout: buf, stderr, truncated: false, overstayed })
}

#[cfg(test)]
mod tests {
	#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

	use super::*;

	const TEST: ToolLimits = ToolLimits {
		timeout: Duration::from_secs(10),
		cpu_secs: 10,
		as_bytes: GIB,
		output_cap: 1024,
	};

	/// Takes the opt-out path, so these tests need only coreutils, not `prlimit`.
	fn run_unlimited(program: &str, args: &[&str], limits: &ToolLimits) -> ClResult<Output> {
		let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
		run(command(program, &args, limits, false, true)?, program, limits)
	}

	#[test]
	fn missing_prlimit_refuses_without_opt_out() {
		let refused = command("env", &[], &TEST, false, false);
		assert!(matches!(refused, Err(Error::ServiceUnavailable(_))), "got {refused:?}");
		assert_eq!(command("env", &[], &TEST, false, true).unwrap().get_program(), "env");

		let limited = command("env", &[], &TEST, true, false).unwrap();
		assert_eq!(limited.get_program(), "prlimit");
		let args: Vec<&OsStr> = limited.get_args().collect();
		assert_eq!(args, ["--as=1073741824", "--cpu=10", "--", "env"]);
	}

	#[test]
	fn env_is_cleared_to_the_allowlist() {
		let out = run_unlimited("env", &[], &TEST).unwrap();
		assert!(out.status.success());
		let text = String::from_utf8(out.stdout).unwrap();
		for line in text.lines() {
			assert!(line.starts_with("PATH=") || line.starts_with("LANG="), "leaked: {line}");
		}
		assert!(text.contains("PATH="));
	}

	#[test]
	fn timeout_kills_the_child() {
		let limits = ToolLimits { timeout: Duration::from_millis(200), ..TEST };
		let start = Instant::now();
		let result = run_unlimited("sleep", &["30"], &limits);
		assert!(matches!(result, Err(Error::Timeout)), "got {result:?}");
		assert!(start.elapsed() < Duration::from_secs(5));
	}

	#[test]
	fn overstay_after_eof_keeps_the_output() {
		let limits = ToolLimits { timeout: Duration::from_millis(200), ..TEST };
		let start = Instant::now();
		let out =
			run_unlimited("sh", &["-c", "echo hi; exec >&-; exec sleep 30"], &limits).unwrap();
		assert!(out.overstayed);
		assert_eq!(out.stdout, b"hi\n");
		assert!(start.elapsed() < Duration::from_secs(5));
	}

	#[test]
	fn grandchild_holding_stderr_is_killed() {
		let limits = ToolLimits { timeout: Duration::from_millis(300), ..TEST };
		let start = Instant::now();
		let out = run_unlimited("sh", &["-c", "sleep 30 >/dev/null & echo hi"], &limits).unwrap();
		assert_eq!(out.stdout, b"hi\n");
		assert!(start.elapsed() < Duration::from_secs(5), "took {:?}", start.elapsed());
	}

	/// Real `prlimit` path; skipped where it is missing.
	fn run_limited(args: &[&str], limits: &ToolLimits) -> Option<ClResult<Output>> {
		if !prlimit_available() {
			eprintln!("skip: prlimit missing");
			return None;
		}
		let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
		Some(run(command("sh", &args, limits, true, false).unwrap(), "sh", limits))
	}

	#[test]
	fn prlimit_wrapped_tool_runs() {
		let Some(out) = run_limited(&["-c", "echo ok"], &TEST) else { return };
		let out = out.unwrap();
		assert!(out.status.success());
		assert_eq!(out.stdout, b"ok\n");
	}

	#[test]
	fn prlimit_cpu_limit_kills() {
		let limits = ToolLimits { cpu_secs: 1, timeout: Duration::from_secs(20), ..TEST };
		let start = Instant::now();
		let Some(out) = run_limited(&["-c", "while :; do :; done"], &limits) else { return };
		let out = out.unwrap();
		assert!(!out.status.success());
		assert!(start.elapsed() < Duration::from_secs(10), "took {:?}", start.elapsed());
	}

	#[test]
	fn stdout_past_the_cap_kills_and_truncates() {
		let out = run_unlimited("yes", &[], &TEST).unwrap();
		assert!(out.truncated);
		assert_eq!(out.stdout.len(), TEST.output_cap);
	}

	#[test]
	fn stderr_past_the_cap_is_drained_not_fatal() {
		let out =
			run_unlimited("sh", &["-c", "head -c 100000 /dev/zero >&2; exit 3"], &TEST).unwrap();
		assert!(!out.truncated);
		assert_eq!(out.status.code(), Some(3));
		assert_eq!(out.stderr.len(), TEST.output_cap);
	}
}

// vim: ts=4
