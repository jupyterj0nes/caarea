//! How many threads a run takes and how much evidence it holds in flight, decided from the
//! machine when the flags do not say.
//!
//! Threads, as masstin decides them: the pool is the cores the process may use
//! (`std::thread::available_parallelism`, which honours an affinity mask and a container's CPU
//! quota) but one, left to the system: eleven on a desktop of twelve, ninety-five on a server
//! of ninety-six, one on a machine of one to three. `CAAREA_RESERVE_CORES` leaves more (the
//! window asks two for the runs it starts: itself and the session need a core of their own).
//! The pool is the ceiling; what is put to work when a wave of files starts is what the machine
//! has idle right then, less the cores left to the system, measured over a short moment and
//! again at most once a second, so the run follows the machine as other work comes and goes.
//! A small EVTX takes one thread: a pool woken for a handful of chunks costs more than it
//! saves. `--threads N` or `RAYON_NUM_THREADS` fix the figure instead and nothing is measured;
//! `1` runs every stage in series. Every parallel stage shares rayon's global pool (the evtx
//! crate's chunk decoding too), so the total never exceeds the figure.
//!
//! Memory: a file being parsed costs several times its size while its records are in flight
//! (an EVTX measured five times: 10 MB of Security log peak 48 MB above the baseline), and
//! the parsers take one file per thread, so a server with many cores holds many files at
//! once. The files of a directory are therefore parsed in waves: within a wave the `workers`
//! largest files together cost at most the budget, a quarter of the memory free when the run
//! starts (512 MiB at least, 2 GiB when the system does not say; `CAAREA_FILE_BUDGET=<bytes>`
//! overrides). On a machine with memory to spare every directory is one wave and nothing
//! changes; on a machine with many cores and little memory the waves keep the run out of swap.
//! The waves are cut in the order the files were listed and collected in that order, so the
//! timeline does not depend on the budget, the thread count or the memory of the machine.

use std::ops::Range;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

static WORKERS: OnceLock<usize> = OnceLock::new();
static ASKED: OnceLock<bool> = OnceLock::new();
static BUDGET: OnceLock<u64> = OnceLock::new();

/// What was decided for this run, for the console line.
#[derive(Debug, Clone)]
pub struct Decision {
    /// threads of the pool
    pub workers: usize,
    /// cores the process may use
    pub cores: usize,
    /// the figure came from `--threads` or `RAYON_NUM_THREADS`
    pub asked: bool,
    /// cores left to the rest of the machine when the figure was not asked
    pub reserve: usize,
    /// bytes a wave of files may cost at once
    pub budget: u64,
    /// physical memory free when the run started, when the system said
    pub free: Option<u64>,
}

/// Bytes of memory an EVTX file costs while it is being parsed, per byte of file (measured:
/// a 10,308 KB Security log peaked 48 MB above the baseline on one thread, a 2,116 KB
/// Application log 22 MB, with records extracted in batches of 4,096).
pub const EVTX_COST_PER_BYTE: u64 = 5;

/// Bytes a registry hive costs while it is being parsed, per byte of file: the hive is read
/// whole and walked, the rows are a fraction of it (an estimate, not a measurement; it only
/// decides how many hives share a wave, never what they produce).
pub const HIVE_COST_PER_BYTE: u64 = 3;

/// The cores a run leaves to the rest of the machine: one, or what `CAAREA_RESERVE_CORES` says.
pub fn reserved() -> usize {
    reserved_from(std::env::var("CAAREA_RESERVE_CORES").ok().as_deref())
}

/// [`reserved`] from the variable's text: a whole number, one at least; one when it is not one.
pub fn reserved_from(v: Option<&str>) -> usize {
    v.and_then(|s| s.trim().parse::<usize>().ok()).filter(|&n| n >= 1).unwrap_or(1)
}

/// The pool on a machine of `cores` with `reserve` left to the system: the rest when there are
/// four or more, one thread otherwise.
pub fn policy_leaving(cores: usize, reserve: usize) -> usize {
    if cores >= 4 {
        cores.saturating_sub(reserve.max(1)).max(1)
    } else {
        1
    }
}

/// The idle cores less the ones left to the system, within the pool, one at least.
pub fn idle_workers_leaving(idle_cores: f32, workers: usize, reserve: usize) -> usize {
    ((idle_cores - reserve.max(1) as f32).floor().max(1.0) as usize).min(workers.max(1))
}

/// The threads worth putting to work right now: the cores idle at this moment less the ones
/// left to the system, never more than the pool, never less than one; the pool itself when
/// `--threads` fixed it. Measured over 150 ms, at most once a second.
pub fn available_now() -> usize {
    static LAST: Mutex<Option<(Instant, usize)>> = Mutex::new(None);
    let workers = workers();
    if workers <= 1 || ASKED.get().copied().unwrap_or(false) {
        return workers;
    }
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, n)) = *last {
        if at.elapsed() < Duration::from_secs(1) {
            return n;
        }
    }
    let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    let idle = idle_fraction(Duration::from_millis(150)).unwrap_or(1.0);
    let n = idle_workers_leaving(idle * cores as f32, workers, reserved());
    *last = Some((Instant::now(), n));
    n
}

/// Runs a parallel stage on what the machine has idle now: on the global pool when all of it
/// is free to take, else on a smaller pool of [`available_now`] threads, so every `par_iter`
/// inside (the evtx crate's too) is held to that figure. The result never depends on it.
pub fn on_idle_cores<R: Send>(stage: impl FnOnce() -> R + Send) -> R {
    static POOLS: Mutex<Vec<(usize, Arc<rayon::ThreadPool>)>> = Mutex::new(Vec::new());
    let n = available_now();
    if n >= workers() {
        return stage();
    }
    let pool = {
        let mut pools = POOLS.lock().unwrap_or_else(|e| e.into_inner());
        match pools.iter().find(|(size, _)| *size == n) {
            Some((_, p)) => Some(p.clone()),
            None => rayon::ThreadPoolBuilder::new().num_threads(n).thread_name(move |i| format!("caarea-{}of{}", i, n)).build().ok().map(|p| {
                let p = Arc::new(p);
                pools.push((n, p.clone()));
                p
            }),
        }
    };
    match pool {
        Some(p) => p.install(stage),
        None => stage(),
    }
}

/// The threads worth giving an EVTX file of `bytes`: it is decoded a 64 KiB chunk at a time,
/// and a pool woken for a file of a handful of chunks costs more than it saves. A thread for
/// every four chunks, the threads of the pool the stage runs on at most, one at least.
pub fn for_bytes(bytes: u64) -> usize {
    for_bytes_within(bytes, rayon::current_num_threads())
}

/// [`for_bytes`] with the ceiling given.
pub fn for_bytes_within(bytes: u64, ceiling: usize) -> usize {
    (bytes / 65_536 / 4).clamp(1, ceiling.max(1) as u64) as usize
}

/// The threads for this run: `asked` when it says one or more, the cores but the ones left to
/// the system otherwise; and the memory budget for the files in flight.
pub fn decide(asked: Option<usize>) -> Decision {
    let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    let reserve = reserved();
    let (workers, was_asked) = match asked {
        Some(n) if n >= 1 => (n, true),
        _ => (policy_leaving(cores, reserve), false),
    };
    let free = available_memory();
    let budget = match std::env::var("CAAREA_FILE_BUDGET").ok().and_then(|s| s.trim().parse::<u64>().ok()) {
        Some(b) if b > 0 => b,
        _ => free.map(|m| (m / 4).max(512 << 20)).unwrap_or(2 << 30),
    };
    Decision { workers, cores, asked: was_asked, reserve, budget, free }
}

/// Builds the global pool with the figure (even when it is the machine's: rayon would otherwise
/// size its own the first time a stage touches it) and records the budget. Once per process.
pub fn install(d: &Decision) -> Result<(), String> {
    if WORKERS.set(d.workers).is_err() {
        return Ok(());
    }
    let _ = BUDGET.set(d.budget);
    let _ = ASKED.set(d.asked);
    rayon::ThreadPoolBuilder::new()
        .num_threads(d.workers)
        .thread_name(|i| format!("caarea-{}", i))
        .build_global()
        .map_err(|e| format!("cannot build the thread pool: {}", e))
}

/// The threads of this run: one before `install`.
pub fn workers() -> usize {
    WORKERS.get().copied().unwrap_or(1)
}

/// The memory budget of this run for files in flight, bytes.
pub fn file_budget() -> u64 {
    BUDGET.get().copied().unwrap_or(2 << 30)
}

/// One line for the console: what the run decided and why.
pub fn banner(d: &Decision) -> String {
    let threads = if d.asked {
        format!("{} (asked; the machine has {})", d.workers, d.cores)
    } else {
        let left = d.cores.saturating_sub(d.workers);
        format!("{} ({} core{}, {} left to the rest of the machine; fewer while it is busy; --threads fixes it, 1 runs serial)", d.workers, d.cores, if d.cores == 1 { "" } else { "s" }, left)
    };
    let budget = match d.free {
        Some(free) => format!("{} for the files in flight ({} free)", human(d.budget), human(free)),
        None => format!("{} for the files in flight (the system does not say what is free)", human(d.budget)),
    };
    format!("Threads: {}; memory budget {}", threads, budget)
}

fn human(bytes: u64) -> String {
    if bytes >= 1 << 30 {
        format!("{:.1} GiB", bytes as f64 / (1u64 << 30) as f64)
    } else {
        format!("{} MiB", bytes >> 20)
    }
}

/// Cuts the files of a directory into the waves the budget allows, in the order given: within
/// a wave the `workers` largest files (the most that are in flight at once) together cost at
/// most `budget`. A file that alone exceeds it is a wave of its own. The ranges cover
/// `0..sizes.len()` in order, so collecting wave after wave keeps the file order.
pub fn waves(sizes: &[u64], cost_per_byte: u64, budget: u64, workers: usize) -> Vec<Range<usize>> {
    let k = workers.max(1);
    let mut out = Vec::new();
    let mut start = 0;
    // the k largest costs of the current wave, smallest first
    let mut top: Vec<u64> = Vec::with_capacity(k + 1);
    let mut top_sum: u64 = 0;
    for (i, &size) in sizes.iter().enumerate() {
        let cost = size.saturating_mul(cost_per_byte);
        let would_be = if top.len() < k {
            top_sum.saturating_add(cost)
        } else if cost > top[0] {
            top_sum - top[0] + cost
        } else {
            top_sum
        };
        if i > start && would_be > budget {
            out.push(start..i);
            start = i;
            top.clear();
            top_sum = 0;
        }
        // admit the file into the current wave
        let pos = top.partition_point(|&c| c < cost);
        top.insert(pos, cost);
        top_sum = top_sum.saturating_add(cost);
        if top.len() > k {
            top_sum -= top.remove(0);
        }
    }
    if start < sizes.len() {
        out.push(start..sizes.len());
    }
    out
}

/// Sizes of the files at `paths`, zero when the file system does not say.
pub fn sizes_of<P: AsRef<std::path::Path>>(paths: &[P]) -> Vec<u64> {
    paths.iter().map(|p| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)).collect()
}

/// The share of the machine's cores that sat idle over `window`, when the system tells.
#[cfg(windows)]
pub fn idle_fraction(window: Duration) -> Option<f32> {
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemTimes(idle: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> i32;
    }
    fn times() -> Option<(u64, u64)> {
        let (mut i, mut k, mut u) = (FileTime::default(), FileTime::default(), FileTime::default());
        // SAFETY: three out-parameters of the documented size.
        let ok = unsafe { GetSystemTimes(&mut i, &mut k, &mut u) };
        let v = |t: FileTime| (t.high as u64) << 32 | t.low as u64;
        // the kernel time counts the idle time too
        (ok != 0).then(|| (v(i), v(k) + v(u)))
    }
    let (i0, t0) = times()?;
    std::thread::sleep(window);
    let (i1, t1) = times()?;
    let total = t1.saturating_sub(t0);
    (total > 0).then(|| (i1.saturating_sub(i0) as f32 / total as f32).clamp(0.0, 1.0))
}

#[cfg(target_os = "linux")]
pub fn idle_fraction(window: Duration) -> Option<f32> {
    fn cpu_line() -> Option<(u64, u64)> {
        let text = std::fs::read_to_string("/proc/stat").ok()?;
        parse_proc_stat_cpu(text.lines().next()?)
    }
    let (i0, t0) = cpu_line()?;
    std::thread::sleep(window);
    let (i1, t1) = cpu_line()?;
    let total = t1.saturating_sub(t0);
    (total > 0).then(|| (i1.saturating_sub(i0) as f32 / total as f32).clamp(0.0, 1.0))
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn idle_fraction(_window: Duration) -> Option<f32> {
    None
}

/// `cpu  user nice system idle iowait irq softirq steal …` of /proc/stat: (idle + iowait, total).
#[allow(dead_code)]
fn parse_proc_stat_cpu(line: &str) -> Option<(u64, u64)> {
    let mut it = line.split_whitespace();
    if it.next()? != "cpu" {
        return None;
    }
    let v: Vec<u64> = it.filter_map(|x| x.parse().ok()).collect();
    if v.len() < 4 {
        return None;
    }
    let idle = v[3] + v.get(4).copied().unwrap_or(0);
    Some((idle, v.iter().sum()))
}

/// Physical memory free right now, bytes, when the system tells.
#[cfg(windows)]
pub fn available_memory() -> Option<u64> {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let mut m: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    m.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
    // SAFETY: a documented Win32 call that fills the struct whose size it is told.
    let ok = unsafe { GlobalMemoryStatusEx(&mut m) };
    (ok != 0 && m.ullAvailPhys > 0).then_some(m.ullAvailPhys)
}

#[cfg(target_os = "linux")]
pub fn available_memory() -> Option<u64> {
    // MemAvailable is what the kernel estimates can be used without swapping; inside a
    // container with a memory limit the cgroup's own figure is the smaller of the two.
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let line = text.lines().find(|l| l.starts_with("MemAvailable:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    let mut avail = kb * 1024;
    if let Some(limit) = cgroup_memory_limit() {
        avail = avail.min(limit);
    }
    Some(avail)
}

#[cfg(target_os = "linux")]
fn cgroup_memory_limit() -> Option<u64> {
    for path in ["/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"] {
        if let Ok(text) = std::fs::read_to_string(path) {
            let text = text.trim();
            if text == "max" {
                return None;
            }
            if let Ok(v) = text.parse::<u64>() {
                // the v1 "unlimited" is a very large number
                if v < 1 << 60 {
                    return Some(v);
                }
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
pub fn available_memory() -> Option<u64> {
    // the system does not say what is free in one call: half of what there is
    let mut total: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    // SAFETY: hw.memsize is a u64; the buffer and its length are given.
    let rc = unsafe { libc::sysctlbyname(c"hw.memsize".as_ptr(), &mut total as *mut u64 as *mut _, &mut len, std::ptr::null_mut(), 0) };
    (rc == 0 && total > 0).then_some(total / 2)
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn available_memory() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cores_but_one_unless_asked() {
        let d = decide(None);
        assert_eq!(d.workers, policy_leaving(d.cores, d.reserve));
        assert!(!d.asked);
        assert!(d.budget >= 512 << 20);
        let d = decide(Some(3));
        assert_eq!(d.workers, 3);
        assert!(d.asked);
        let d = decide(Some(0));
        assert_eq!(d.workers, policy_leaving(d.cores, d.reserve), "zero means the machine decides");
    }

    #[test]
    fn a_core_is_left_and_what_is_idle_goes_to_work() {
        assert_eq!(policy_leaving(1, 1), 1);
        assert_eq!(policy_leaving(3, 1), 1);
        assert_eq!(policy_leaving(4, 1), 3);
        assert_eq!(policy_leaving(12, 1), 11);
        assert_eq!(policy_leaving(12, 2), 10, "the window's runs leave two");
        assert_eq!(policy_leaving(4, 9), 1, "never fewer than one");
        assert_eq!(policy_leaving(12, 0), 11, "one at least is left");
        // eight idle of a pool of eleven: seven go; a busy machine still gets one thread
        assert_eq!(idle_workers_leaving(8.4, 11, 1), 7);
        assert_eq!(idle_workers_leaving(8.4, 11, 2), 6);
        assert_eq!(idle_workers_leaving(0.3, 11, 1), 1);
        assert_eq!(idle_workers_leaving(100.0, 63, 1), 63);
        assert_eq!(reserved_from(None), 1);
        assert_eq!(reserved_from(Some(" 2 ")), 2);
        assert_eq!(reserved_from(Some("0")), 1);
        assert_eq!(reserved_from(Some("two")), 1);
        // before `install` the pool is one, and a stage runs where it is
        assert_eq!(available_now(), 1);
        assert_eq!(on_idle_cores(|| 7), 7);
        // a small log takes one thread, a big one the pool
        assert_eq!(for_bytes_within(100 << 10, 11), 1);
        assert_eq!(for_bytes_within(1 << 20, 11), 4);
        assert_eq!(for_bytes_within(1 << 30, 11), 11);
        assert_eq!(for_bytes_within(0, 0), 1);
        assert_eq!(parse_proc_stat_cpu("cpu  100 0 50 800 50 0 0 0 0 0"), Some((850, 1000)));
        assert_eq!(parse_proc_stat_cpu("cpu0 1 2 3 4"), None);
        if cfg!(any(windows, target_os = "linux")) {
            let f = idle_fraction(Duration::from_millis(50)).unwrap();
            assert!((0.0..=1.0).contains(&f), "{}", f);
        }
    }

    #[test]
    fn waves_cover_the_files_in_order() {
        // everything fits: one wave
        assert_eq!(waves(&[10, 20, 30], 5, 1000, 4), vec![0..3]);
        // nothing to do
        assert!(waves(&[], 5, 1000, 4).is_empty());
        // two threads: the two largest of a wave may cost at most 100
        // costs: 50, 50, 50, 50 -> any two cost 100: one wave
        assert_eq!(waves(&[10, 10, 10, 10], 5, 100, 2), vec![0..4]);
        // costs 50, 60, 50, 50: 50+60 > 100 cuts before the 60, 60+50 > 100 cuts after it,
        // the last two cost 100 together
        assert_eq!(waves(&[10, 12, 10, 10], 5, 100, 2), vec![0..1, 1..2, 2..4]);
        // the same files with budget 110: 50+60 fits, 60+50 fits, 60+50+50 holds the two
        // largest at 110: one wave
        assert_eq!(waves(&[10, 12, 10, 10], 5, 110, 2), vec![0..4]);
        // a file beyond the budget alone is a wave of its own, before and after
        assert_eq!(waves(&[1, 500, 1, 1], 5, 100, 8), vec![0..1, 1..2, 2..4]);
        // one thread: only the largest file of a wave counts
        assert_eq!(waves(&[30, 30, 30, 30], 5, 150, 1), vec![0..4]);
        assert_eq!(waves(&[30, 40, 30], 5, 150, 1), vec![0..1, 1..2, 2..3]);
        // the ranges always tile 0..n
        let sizes: Vec<u64> = (0..97).map(|i| (i * 7919 % 101) as u64).collect();
        for k in [1, 2, 5, 64] {
            for budget in [1, 50, 500, 5000, 1 << 40] {
                let w = waves(&sizes, 5, budget, k);
                assert_eq!(w.first().map(|r| r.start), Some(0));
                assert_eq!(w.last().map(|r| r.end), Some(sizes.len()));
                for pair in w.windows(2) {
                    assert_eq!(pair[0].end, pair[1].start);
                    assert!(!pair[0].is_empty());
                }
            }
        }
    }

    #[test]
    fn banner_says_what_was_decided() {
        let d = Decision { workers: 11, cores: 12, asked: false, reserve: 1, budget: 3 << 30, free: Some(12 << 30) };
        assert_eq!(banner(&d), "Threads: 11 (12 cores, 1 left to the rest of the machine; fewer while it is busy; --threads fixes it, 1 runs serial); memory budget 3.0 GiB for the files in flight (12.0 GiB free)");
        let d = Decision { workers: 1, cores: 8, asked: true, reserve: 1, budget: 512 << 20, free: None };
        assert!(banner(&d).starts_with("Threads: 1 (asked; the machine has 8); memory budget 512 MiB"));
    }

    #[test]
    fn the_machine_says_something() {
        // on the three platforms we build for the figure exists and is plausible
        if let Some(free) = available_memory() {
            assert!(free > 64 << 20, "free memory {} bytes", free);
        }
    }
}
