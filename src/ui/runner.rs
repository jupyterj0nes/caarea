//! A run from the window: caarea itself in a process of its own, with `--progress-json`, so
//! evidence that exhausts the memory ends that run and not the window, and Stop ends it.
//! Its lines come back over a channel; the window reads what has arrived once a frame.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub enum Msg {
    /// A line of `--progress-json`.
    Event(serde_json::Value),
    /// Anything else the run said (its errors, a warning of a library).
    Said(String),
    /// The run ended, with its exit code when it has one.
    Ended(Option<i32>),
}

/// The cores a run started from the window leaves to the window and the session
/// (`CAAREA_RESERVE_CORES`; a run from a console leaves one).
const WINDOW_RESERVE_CORES: usize = 2;

/// Removes what a run that did not end by itself left unpacked in the temporary folder: a run
/// that is stopped has no chance to clean after itself, and an image's files can be gigabytes.
/// Only the folders that run named after its own process id; `--stage-dir` is never touched.
fn sweep_staging(pid: u32) {
    let prefix = format!("caarea_ingest_{}_", pid);
    if let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) {
        for e in entries.flatten() {
            if e.file_name().to_string_lossy().starts_with(&prefix) && e.path().is_dir() {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
}

/// The engine tied to the life of the window (Windows): a job object that ends every
/// process in it when its last handle closes. The window holds the only handle, so a window
/// that breaks or is ended from outside takes the run with it.
#[cfg(windows)]
mod job {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    #[repr(C)]
    #[derive(Default)]
    struct BasicLimits {
        per_process_user_time: i64,
        per_job_user_time: i64,
        limit_flags: u32,
        minimum_working_set: usize,
        maximum_working_set: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    /// `JOBOBJECT_EXTENDED_LIMIT_INFORMATION`.
    #[repr(C)]
    #[derive(Default)]
    struct ExtendedLimits {
        basic: BasicLimits,
        io: [u64; 6],
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory: usize,
        peak_job_memory: usize,
    }

    const EXTENDED_LIMIT_INFORMATION: i32 = 9;
    const KILL_ON_JOB_CLOSE: u32 = 0x2000;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> *mut c_void;
        fn SetInformationJobObject(job: *mut c_void, class: i32, info: *const c_void, len: u32) -> i32;
        fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
        fn TerminateJobObject(job: *mut c_void, exit_code: u32) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    /// The handle of the job, as a number so that it can go from thread to thread.
    pub struct Job(usize);

    impl Job {
        /// Puts a process that was just started in a job of its own. `None` when Windows
        /// does not let it: the run goes on without.
        pub fn holding(child: &std::process::Child) -> Option<Job> {
            // SAFETY: plain calls into kernel32 with a handle this function owns, the handle
            // of a child that is alive, and a structure of the size given.
            unsafe {
                let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if job.is_null() {
                    return None;
                }
                let job = Job(job as usize);
                let mut limits = ExtendedLimits::default();
                limits.basic.limit_flags = KILL_ON_JOB_CLOSE;
                let set = SetInformationJobObject(job.0 as *mut c_void, EXTENDED_LIMIT_INFORMATION, &limits as *const ExtendedLimits as *const c_void, std::mem::size_of::<ExtendedLimits>() as u32);
                if set == 0 || AssignProcessToJobObject(job.0 as *mut c_void, child.as_raw_handle()) == 0 {
                    return None;
                }
                Some(job)
            }
        }

        /// Ends every process of the job: the engine and anything it started.
        pub fn end(&self) {
            // SAFETY: the handle is open until this value is dropped.
            unsafe {
                TerminateJobObject(self.0 as *mut c_void, 1);
            }
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: the handle was opened by `holding` and is closed once, here.
            unsafe {
                CloseHandle(self.0 as *mut c_void);
            }
        }
    }
}

pub struct Run {
    rx: Receiver<Msg>,
    child: Arc<Mutex<Option<Child>>>,
    #[cfg(windows)]
    job: Option<job::Job>,
    pid: u32,
    /// The end of the run was told to the window.
    ended: bool,
    pub started: Instant,
    pub stopped: bool,
    pub command: String,
}

/// A command line as it would be typed, for the analyst to read or copy.
pub fn shown(args: &[String]) -> String {
    let mut out = String::from("caarea");
    for a in args {
        out.push(' ');
        if a.is_empty() || a.contains([' ', '\t', '&', '(', ')']) {
            out.push('"');
            out.push_str(a);
            out.push('"');
        } else {
            out.push_str(a);
        }
    }
    out
}

impl Run {
    /// Starts caarea with these arguments. `wake` is called whenever a line arrives.
    pub fn start(args: &[String], wake: impl Fn() + Send + Clone + 'static) -> Result<Run, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut run = Self::start_exe(&exe, args, wake)?;
        run.command = shown(args);
        Ok(run)
    }

    /// Starts a program and reads what it says, line by line.
    pub(super) fn start_exe(exe: &std::path::Path, args: &[String], wake: impl Fn() + Send + Clone + 'static) -> Result<Run, String> {
        let mut cmd = Command::new(exe);
        cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        // the window and, over remote desktop, the session that carries it need a core of
        // their own while the evidence is read; a figure set in the environment stands
        if std::env::var_os("CAAREA_RESERVE_CORES").is_none() {
            cmd.env("CAAREA_RESERVE_CORES", WINDOW_RESERVE_CORES.to_string());
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        let mut child = cmd.spawn().map_err(|e| format!("caarea could not be started: {e}"))?;
        #[cfg(windows)]
        let job = job::Job::holding(&child);
        let pid = child.id();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let (tx, rx) = channel();
        let child = Arc::new(Mutex::new(Some(child)));

        let err_tx = tx.clone();
        let err_wake = wake.clone();
        let err_thread = std::thread::spawn(move || {
            if let Some(e) = stderr {
                for line in BufReader::new(e).split(b'\n').map_while(Result::ok) {
                    let line = String::from_utf8_lossy(&line).trim_end().to_string();
                    // the timing lines of the engine are for a terminal
                    if !line.is_empty() && !line.starts_with("[timing]") && err_tx.send(Msg::Said(line)).is_ok() {
                        err_wake();
                    }
                }
            }
        });
        let waited = child.clone();
        std::thread::spawn(move || {
            if let Some(o) = stdout {
                for line in BufReader::new(o).split(b'\n').map_while(Result::ok) {
                    let line = String::from_utf8_lossy(&line).trim_end().to_string();
                    if line.is_empty() {
                        continue;
                    }
                    let msg = match serde_json::from_str::<serde_json::Value>(&line) {
                        Ok(v) if v.get("event").is_some() => Msg::Event(v),
                        _ => Msg::Said(line),
                    };
                    if tx.send(msg).is_err() {
                        break;
                    }
                    wake();
                }
            }
            // the last thing it said is in before the end is told
            let _ = err_thread.join();
            // the end is asked for again and again, the lock held only for the asking: Stop,
            // on the window's thread, takes the same lock and must never wait for the run
            let code = loop {
                let state = match waited.lock() {
                    Ok(mut c) => c.as_mut().map(|c| c.try_wait()),
                    Err(_) => None,
                };
                match state {
                    Some(Ok(None)) => std::thread::sleep(std::time::Duration::from_millis(25)),
                    Some(Ok(Some(status))) => break status.code(),
                    Some(Err(_)) | None => break None,
                }
            };
            if code != Some(0) {
                sweep_staging(pid);
            }
            let _ = tx.send(Msg::Ended(code));
            wake();
        });
        Ok(Run {
            rx,
            child,
            #[cfg(windows)]
            job,
            pid,
            ended: false,
            started: Instant::now(),
            stopped: false,
            command: shown(args),
        })
    }

    /// What arrived since the last frame. Threads that broke before they told the end of
    /// the run are not waited for: the run is ended and its end is told here.
    pub fn poll(&mut self) -> Vec<Msg> {
        let mut out = Vec::new();
        loop {
            match self.rx.try_recv() {
                Ok(msg) => {
                    self.ended |= matches!(msg, Msg::Ended(_));
                    out.push(msg);
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    if !self.ended {
                        self.ended = true;
                        self.end();
                        out.push(Msg::Said("Error: the run is no longer watched (the thread that reads it broke); it was ended".to_string()));
                        out.push(Msg::Ended(None));
                    }
                    break;
                }
            }
        }
        out
    }

    /// Ends the engine and what it started. Never waits.
    fn end(&mut self) {
        #[cfg(windows)]
        if let Some(job) = &self.job {
            job.end();
        }
        if let Ok(mut c) = self.child.lock() {
            if let Some(c) = c.as_mut() {
                let _ = c.kill();
            }
        }
    }

    pub fn stop(&mut self) {
        self.stopped = true;
        self.end();
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        // a window that closes takes its run with it, and what the run had unpacked
        let alive = self.child.lock().ok().and_then(|mut c| c.as_mut().map(|c| matches!(c.try_wait(), Ok(None)))).unwrap_or(false);
        if alive {
            self.end();
            // an ended process is gone in a moment; the lock is held only to ask
            for _ in 0..200 {
                let gone = self.child.lock().ok().and_then(|mut c| c.as_mut().map(|c| !matches!(c.try_wait(), Ok(None)))).unwrap_or(true);
                if gone {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            sweep_staging(self.pid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn a_command_is_shown_as_it_would_be_typed() {
        let args: Vec<String> = ["-d", "D:\\my case", "-o", "x.csv", "--hunt"].iter().map(|s| s.to_string()).collect();
        assert_eq!(shown(&args), "caarea -d \"D:\\my case\" -o x.csv --hunt");
    }

    /// A shell and the arguments that make it run a line.
    fn shell(line: &str) -> (std::path::PathBuf, Vec<String>) {
        if cfg!(windows) {
            ("cmd.exe".into(), vec!["/c".to_string(), line.to_string()])
        } else {
            ("sh".into(), vec!["-c".to_string(), line.to_string()])
        }
    }

    /// What a run says until it ends, and the code it ended with.
    fn to_the_end(run: &mut Run, most: Duration) -> (Vec<String>, Option<Option<i32>>) {
        let end = Instant::now() + most;
        let mut said = Vec::new();
        while Instant::now() < end {
            for msg in run.poll() {
                match msg {
                    Msg::Said(line) => said.push(line),
                    Msg::Event(v) => said.push(v.to_string()),
                    Msg::Ended(code) => return (said, Some(code)),
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        (said, None)
    }

    #[test]
    fn a_run_says_its_lines_and_then_its_end() {
        let (exe, args) = shell("echo one&& echo two&& exit 3");
        let mut run = Run::start_exe(&exe, &args, || {}).unwrap();
        let (said, ended) = to_the_end(&mut run, Duration::from_secs(20));
        assert_eq!(ended, Some(Some(3)), "{:?}", said);
        assert_eq!(said.iter().map(|l| l.trim()).collect::<Vec<_>>(), vec!["one", "two"]);
        assert!(run.poll().is_empty(), "the end is told once");
    }

    #[test]
    fn stop_never_waits_for_the_run_and_ends_what_the_run_started() {
        // a shell that starts another program and waits for it: a minute of it
        let line = if cfg!(windows) { "ping -n 60 127.0.0.1" } else { "sleep 60" };
        let (exe, args) = shell(line);
        let mut run = Run::start_exe(&exe, &args, || {}).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let asked = Instant::now();
        run.stop();
        assert!(asked.elapsed() < Duration::from_millis(500), "Stop waited {:?}", asked.elapsed());
        // the end comes when the last program that held the output is gone
        let (_, ended) = to_the_end(&mut run, Duration::from_secs(10));
        assert!(ended.is_some(), "the run did not end");
        assert!(run.stopped);
    }

    #[cfg(windows)]
    #[test]
    fn a_process_in_the_job_ends_when_the_job_is_let_go() {
        use std::os::windows::process::CommandExt;
        let mut child = Command::new("ping").args(["-n", "60", "127.0.0.1"]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).creation_flags(0x0800_0000).spawn().unwrap();
        let job = job::Job::holding(&child).expect("a job");
        std::thread::sleep(Duration::from_millis(200));
        assert!(matches!(child.try_wait(), Ok(None)), "it runs while the job is held");
        // what Windows does to the handle of a window that is gone
        drop(job);
        let end = Instant::now() + Duration::from_secs(10);
        while matches!(child.try_wait(), Ok(None)) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(matches!(child.try_wait(), Ok(Some(_))), "the process outlived its job");
    }
}
