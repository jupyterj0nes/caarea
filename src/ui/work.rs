//! What the window hands to other threads so that a frame never waits: the rows shown are
//! worked out by one thread (the newest question wins, an older answer is dropped), marks
//! are written into the timeline files by one writer, and evidence is looked under by a
//! few walkers. Each tells the window when it has something, and a thread that broke is
//! seen as broken, not waited on.

use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex};

use super::data::{write_marks, Ask, Patch, Timeline};
use super::timeline::Tracks;

/// Called by a thread that has something for the window: it asks for a frame.
pub type Wake = Arc<dyn Fn() + Send + Sync>;

// ---------------------------------------------------------------- the rows shown

/// The answer to a question: the rows that pass, and what the tracks draw of them.
pub struct Shown {
    pub rows: Vec<usize>,
    pub tracks: Tracks,
    /// The chapters of the rows the hunt flagged, on the host asked for.
    pub story: super::story::Story,
}

pub enum Answer {
    /// Nothing new.
    None,
    Shown(Shown),
    /// The thread is gone: nothing more will come from it.
    Broken,
}

/// The thread that works out the rows shown.
pub struct Filter {
    tx: Sender<(u64, Arc<Timeline>, Ask)>,
    rx: Receiver<(u64, Shown)>,
    /// The number of the last question asked: the thread reads it to know its own is stale.
    asked: Arc<AtomicU64>,
    answered: u64,
    /// The thread was seen to be gone, and that was told.
    gone: bool,
}

impl Filter {
    pub fn new(wake: Wake) -> Filter {
        let (tx, jobs) = channel::<(u64, Arc<Timeline>, Ask)>();
        let (done, rx) = channel();
        let asked = Arc::new(AtomicU64::new(0));
        let latest = asked.clone();
        // a thread that cannot start drops its ends of the channels: seen as broken
        let _ = std::thread::Builder::new().name("caarea-filter".into()).spawn(move || {
            while let Ok(mut job) = jobs.recv() {
                // of the questions that wait, only the newest
                while let Ok(newer) = jobs.try_recv() {
                    job = newer;
                }
                let (n, t, ask) = job;
                let stale = || latest.load(Ordering::Relaxed) != n;
                let shown = ask.rows(&t, &stale).map(|rows| Shown { tracks: Tracks::of(&t, &rows), story: super::story::Story::of(&t, ask.host), rows });
                // the table is let go before the answer is told: the window may want it alone
                drop(t);
                if let Some(shown) = shown.filter(|_| !stale()) {
                    if done.send((n, shown)).is_err() {
                        break;
                    }
                    wake();
                }
            }
        });
        Filter { tx, rx, asked, answered: 0, gone: false }
    }

    /// Asks for the rows of `t` that pass `ask`. Whatever was asked before no longer counts.
    /// False when the thread is gone.
    pub fn ask(&mut self, t: Arc<Timeline>, ask: Ask) -> bool {
        let n = self.asked.fetch_add(1, Ordering::Relaxed) + 1;
        self.tx.send((n, t, ask)).is_ok()
    }

    /// Lets go of what was asked: no answer to it will be taken.
    pub fn cancel(&mut self) {
        self.answered = self.asked.fetch_add(1, Ordering::Relaxed) + 1;
    }

    /// A question was asked and its answer has not come.
    pub fn pending(&self) -> bool {
        self.answered < self.asked.load(Ordering::Relaxed)
    }

    /// The answer to the last question, when it has come. An answer to an older one is dropped.
    pub fn poll(&mut self) -> Answer {
        let mut out = Answer::None;
        loop {
            match self.rx.try_recv() {
                Ok((n, shown)) if n == self.asked.load(Ordering::Relaxed) => {
                    self.answered = n;
                    out = Answer::Shown(shown);
                }
                Ok(_) => {}
                Err(TryRecvError::Empty) => return out,
                Err(TryRecvError::Disconnected) => {
                    // nothing more will come: nothing is waited for
                    self.answered = self.asked.load(Ordering::Relaxed);
                    // told once: the window says it, and asks a new thread at its next question
                    return match out {
                        Answer::None if !std::mem::replace(&mut self.gone, true) => Answer::Broken,
                        got => got,
                    };
                }
            }
        }
    }
}

// ---------------------------------------------------------------- the marks written

/// Marks to write into one timeline file.
#[derive(Debug, Clone, PartialEq)]
pub struct Save {
    pub file: PathBuf,
    pub patches: Vec<Patch>,
    /// The number of this save: the answer carries it.
    pub n: u64,
}

/// How a save ended.
#[derive(Debug, Clone, PartialEq)]
pub struct Saved {
    pub file: PathBuf,
    pub n: u64,
    pub result: Result<(), String>,
}

/// Saves that wait become one write a file: the newest of each record, under the number of
/// the newest save.
fn coalesce(waiting: Vec<Save>) -> Vec<Save> {
    let mut out: Vec<Save> = Vec::new();
    for save in waiting {
        match out.iter_mut().find(|s| s.file == save.file) {
            Some(old) => {
                let newer: HashSet<u64> = save.patches.iter().map(|p| p.record).collect();
                let mut patches = save.patches;
                patches.extend(std::mem::take(&mut old.patches).into_iter().filter(|p| !newer.contains(&p.record)));
                *old = Save { file: save.file, patches, n: save.n };
            }
            None => out.push(save),
        }
    }
    out
}

/// The one thread that writes marks into timeline files.
pub struct Saver {
    tx: Option<Sender<Save>>,
    rx: Receiver<Saved>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Saver {
    pub fn new(wake: Wake) -> Saver {
        Self::with(wake, |save| write_marks(&save.file, &save.patches))
    }

    /// A writer that writes with `write` (the tests give a slow or a failing one).
    fn with(wake: Wake, write: impl Fn(&Save) -> Result<(), String> + Send + 'static) -> Saver {
        let (tx, jobs) = channel::<Save>();
        let (done, rx) = channel();
        let thread = std::thread::Builder::new()
            .name("caarea-save".into())
            .spawn(move || {
                while let Ok(first) = jobs.recv() {
                    let mut waiting = vec![first];
                    waiting.extend(jobs.try_iter());
                    for save in coalesce(waiting) {
                        let result = write(&save);
                        let _ = done.send(Saved { file: save.file, n: save.n, result });
                        wake();
                    }
                }
            })
            .ok();
        Saver { tx: Some(tx), rx, thread }
    }

    /// Hands a save to the writer. False when the writer is gone.
    pub fn save(&self, save: Save) -> bool {
        self.thread.is_some() && self.tx.as_ref().is_some_and(|tx| tx.send(save).is_ok())
    }

    /// What was written since the last look, and whether the writer is gone.
    pub fn poll(&mut self) -> (Vec<Saved>, bool) {
        let mut out = Vec::new();
        loop {
            match self.rx.try_recv() {
                Ok(s) => out.push(s),
                Err(TryRecvError::Empty) => return (out, false),
                Err(TryRecvError::Disconnected) => return (out, true),
            }
        }
    }

    /// Waits for every save handed over to be written, and says how each ended. The writer
    /// takes no more after this.
    pub fn finish(&mut self) -> Vec<Saved> {
        self.tx = None;
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        self.rx.try_iter().collect()
    }
}

// ---------------------------------------------------------------- the evidence looked under

/// The latest of something a thread works out, for the window to take when it draws: one
/// value, the newest, however long the window does not look.
pub struct Latest<T> {
    value: Mutex<Option<T>>,
    done: AtomicBool,
}

impl<T> Default for Latest<T> {
    fn default() -> Self {
        Latest { value: Mutex::new(None), done: AtomicBool::new(false) }
    }
}

impl<T> Latest<T> {
    /// Gives a value when the last one was taken; else the one that waits stays and `make`
    /// is not called (a window that sleeps costs the thread nothing).
    pub fn offer(&self, make: impl FnOnce() -> T) {
        let mut v = self.value.lock().unwrap_or_else(|e| e.into_inner());
        if v.is_none() {
            *v = Some(make());
        }
    }

    /// Gives the last value: it takes the place of any that waits, and no more will come.
    pub fn finish(&self, value: T) {
        *self.value.lock().unwrap_or_else(|e| e.into_inner()) = Some(value);
        self.done.store(true, Ordering::SeqCst);
    }

    /// The last value was given (it may still wait to be taken).
    pub fn is_done(&self) -> bool {
        self.done.load(Ordering::SeqCst)
    }

    pub fn take(&self) -> Option<T> {
        self.value.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

type Job = Box<dyn FnOnce() + Send>;

/// A few threads that take jobs in turn: however many jobs are given, no more than `most`
/// run at once. A thread ends when no job waits.
#[derive(Clone)]
pub struct Walks {
    /// The jobs that wait, and how many threads are running.
    state: Arc<Mutex<(VecDeque<Job>, usize)>>,
    most: usize,
}

impl Walks {
    pub fn new(most: usize) -> Walks {
        Walks { state: Arc::new(Mutex::new((VecDeque::new(), 0))), most: most.max(1) }
    }

    /// Runs a job when a thread is free for it. An error when no thread could be started
    /// and none is running: the job was dropped.
    pub fn run(&self, job: impl FnOnce() + Send + 'static) -> Result<(), String> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.0.push_back(Box::new(job));
        if state.1 >= self.most {
            return Ok(());
        }
        state.1 += 1;
        let shared = self.state.clone();
        let started = std::thread::Builder::new().name("caarea-look".into()).spawn(move || {
            loop {
                let job = {
                    let mut state = shared.lock().unwrap_or_else(|e| e.into_inner());
                    match state.0.pop_front() {
                        Some(job) => job,
                        None => {
                            // counted out under the same lock that saw no job waits
                            state.1 -= 1;
                            return;
                        }
                    }
                };
                // a job that breaks ends alone: the thread goes on to the next
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
            }
        });
        if let Err(e) = started {
            state.1 -= 1;
            if state.1 == 0 {
                state.0.pop_back();
                return Err(e.to_string());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::data::Clause;
    use std::path::Path;
    use std::time::{Duration, Instant};

    fn quiet() -> Wake {
        Arc::new(|| {})
    }

    /// Waits for something that another thread does, a few seconds at most.
    fn until<T>(mut look: impl FnMut() -> Option<T>) -> T {
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(v) = look() {
                return v;
            }
            assert!(Instant::now() < end, "nothing came");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn table(rows: usize) -> Arc<Timeline> {
        let mut body = String::from(crate::timeline::HEADER);
        for i in 0..rows {
            body.push_str(&format!("\n\"2026-11-03T09:{:02}:{:02}.000000Z\",\"WS\",\"evtx:4688\",1,\"live\",\"\",\"\",\"p{}.exe\",\"\",\"u\",\"\",{},\"run {}\",\"x.evtx\",,,,,", i / 60 % 60, i % 60, i % 7, i, i));
        }
        Arc::new(Timeline::read_from(Path::new("nowhere.csv"), body.as_bytes(), 0).unwrap())
    }

    #[test]
    fn the_newest_question_wins_and_an_older_answer_is_dropped() {
        let t = table(5000);
        let woke = Arc::new(AtomicU64::new(0));
        let w = woke.clone();
        let mut f = Filter::new(Arc::new(move || {
            w.fetch_add(1, Ordering::SeqCst);
        }));
        assert!(!f.pending());
        // many questions one after the other, as keys are typed: only the last is answered
        for text in ["p", "p1", "p1.", "p1.exe"] {
            assert!(f.ask(t.clone(), Ask { clauses: vec![Clause::new(Some("process"), text, false)], ..Default::default() }));
        }
        assert!(f.pending());
        let shown = until(|| match f.poll() {
            Answer::Shown(s) => Some(s),
            Answer::None => None,
            Answer::Broken => panic!("the thread broke"),
        });
        assert!(!f.pending());
        assert_eq!(shown.rows.len(), 5000 / 7 + 1);
        assert!(shown.rows.iter().all(|&r| r % 7 == 1));
        assert_eq!(shown.tracks.counts[0].iter().sum::<u32>() as usize, shown.rows.len(), "the tracks come with the rows");
        assert!(woke.load(Ordering::SeqCst) >= 1, "the window is told");
        // nothing else comes: the older questions were dropped or went stale
        std::thread::sleep(Duration::from_millis(50));
        assert!(matches!(f.poll(), Answer::None));
        // a question let go is not answered
        assert!(f.ask(t.clone(), Ask::default()));
        f.cancel();
        assert!(!f.pending());
        std::thread::sleep(Duration::from_millis(50));
        assert!(matches!(f.poll(), Answer::None));
        // the thread holds the table only while it works
        until(|| (Arc::strong_count(&t) == 1).then_some(()));
    }

    #[test]
    fn a_thread_that_is_gone_is_seen_as_gone() {
        // the far ends dropped, as when the thread broke
        let (tx, _) = channel();
        let (_, rx) = channel();
        let mut f = Filter { tx, rx, asked: Arc::new(AtomicU64::new(0)), answered: 0, gone: false };
        assert!(!f.ask(table(1), Ask::default()));
        assert!(matches!(f.poll(), Answer::Broken));
        assert!(!f.pending(), "nothing is waited for");
        assert!(matches!(f.poll(), Answer::None), "it is told once");
        let (tx, _) = channel();
        let (_, rx) = channel();
        let mut s = Saver { tx: Some(tx), rx, thread: None };
        assert!(!s.save(Save { file: PathBuf::from("x"), patches: Vec::new(), n: 1 }));
        assert!(s.poll().1);
    }

    fn patch(record: u64, verdict: &str) -> Patch {
        Patch { record, key: 0, verdict: verdict.into(), notes: String::new() }
    }

    #[test]
    fn saves_that_wait_become_one_write_a_file() {
        let a = |n, patches| Save { file: PathBuf::from("a.csv"), patches, n };
        let b = |n, patches| Save { file: PathBuf::from("b.csv"), patches, n };
        let got = coalesce(vec![a(1, vec![patch(3, "benign"), patch(5, "benign")]), b(2, vec![patch(1, "confirmed")]), a(3, vec![patch(3, "suspicious")])]);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], a(3, vec![patch(3, "suspicious"), patch(5, "benign")]), "the newest of each record, none lost");
        assert_eq!(got[1], b(2, vec![patch(1, "confirmed")]));
    }

    #[test]
    fn the_writer_writes_in_turn_says_how_it_went_and_finishes_what_waits() {
        let written: Arc<Mutex<Vec<Save>>> = Arc::new(Mutex::new(Vec::new()));
        let seen = written.clone();
        let mut s = Saver::with(quiet(), move |save| {
            std::thread::sleep(Duration::from_millis(30));
            seen.lock().unwrap().push(save.clone());
            if save.file == Path::new("bad.csv") {
                Err("no room".to_string())
            } else {
                Ok(())
            }
        });
        // five marks while the first is being written: the file is not written five times
        for n in 1..=5 {
            assert!(s.save(Save { file: PathBuf::from("a.csv"), patches: vec![patch(n, "benign")], n }));
        }
        assert!(s.save(Save { file: PathBuf::from("bad.csv"), patches: vec![patch(1, "benign")], n: 6 }));
        // closing waits for all of it
        let said = s.finish();
        let written = written.lock().unwrap();
        assert!(written.len() < 6, "{} writes", written.len());
        let last_a = written.iter().rev().find(|w| w.file == Path::new("a.csv")).unwrap();
        assert_eq!(last_a.n, 5);
        let all: HashSet<u64> = written.iter().filter(|w| w.file == Path::new("a.csv")).flat_map(|w| w.patches.iter().map(|p| p.record)).collect();
        assert_eq!(all, (1..=5).collect::<HashSet<u64>>(), "every mark was written");
        assert_eq!(said.iter().find(|x| x.n == 5).map(|x| x.result.clone()), Some(Ok(())));
        assert_eq!(said.iter().find(|x| x.n == 6).map(|x| x.result.clone()), Some(Err("no room".to_string())), "a failure is said");
        assert!(!s.save(Save { file: PathBuf::from("a.csv"), patches: Vec::new(), n: 7 }), "nothing is taken after the end");
    }

    #[test]
    fn the_latest_value_is_one_value() {
        let l: Latest<u32> = Latest::default();
        let mut made = 0;
        for n in 0..100 {
            l.offer(|| {
                made += 1;
                n
            });
        }
        assert_eq!((made, l.take(), l.take()), (1, Some(0), None), "a value that waits is not made again");
        l.offer(|| 7);
        assert!(!l.is_done());
        l.finish(9);
        assert!(l.is_done());
        assert_eq!(l.take(), Some(9), "the last value takes the place of one that waits");
    }

    #[test]
    fn no_more_walks_run_at_once_than_allowed() {
        let walks = Walks::new(2);
        let now = Arc::new(AtomicU64::new(0));
        let most = Arc::new(AtomicU64::new(0));
        let done = Arc::new(AtomicU64::new(0));
        for i in 0..12 {
            let (now, most, done) = (now.clone(), most.clone(), done.clone());
            walks
                .run(move || {
                    let n = now.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(n, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(10));
                    now.fetch_sub(1, Ordering::SeqCst);
                    done.fetch_add(1, Ordering::SeqCst);
                    // a job that breaks does not take the others with it
                    assert!(i != 3, "this walk breaks");
                })
                .unwrap();
        }
        until(|| (done.load(Ordering::SeqCst) == 12).then_some(()));
        assert!(most.load(Ordering::SeqCst) <= 2, "{} at once", most.load(Ordering::SeqCst));
        until(|| (walks.state.lock().unwrap().1 == 0).then_some(()));
        // and jobs given after all ended still run
        let again = done.clone();
        walks.run(move || { again.fetch_add(1, Ordering::SeqCst); }).unwrap();
        until(|| (done.load(Ordering::SeqCst) == 13).then_some(()));
    }
}
