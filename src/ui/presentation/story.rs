//! The evidence clock is piecewise linear. The editor and both file formats
//! sample the same schedule, including stills, equal timestamps and slow motion.
use super::{theme, Scene};
use egui::Color32;
use std::{path::Path, sync::Arc};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Clock {
    Relative,
    Utc,
    Hidden,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Position {
    Header,
    Footer,
    Watermark,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pace {
    Fit,
    Rate,
    Steps,
}
#[derive(Debug, Clone, Default)]
pub struct Cue {
    pub caption: String,
    pub emphasize: bool,
    /// Explicit analyst label, separate from ordinary emphasis.
    pub alert: bool,
    /// Optional seconds for the transition ending at this event.
    pub travel: Option<f32>,
    pub hold: f32,
}

#[derive(Clone)]
pub struct Logo {
    pub position: Position,
    pub opacity: f32,
    pub width: f32,
    pub(super) image: Arc<egui::ColorImage>,
    pub(super) id: u64,
}
impl Logo {
    pub fn load(path: &Path) -> Result<Self, String> {
        use std::{
            io::Read,
            sync::atomic::{AtomicU64, Ordering},
        };
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let mut bytes = Vec::new();
        const LIMIT: u64 = 12 * 1024 * 1024;
        let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
        if !file.metadata().is_ok_and(|m| m.is_file()) {
            return Err("Choose a local image file.".into());
        }
        file.take(LIMIT + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        if bytes.len() as u64 > LIMIT {
            return Err("Choose a logo smaller than 12 MiB.".into());
        }
        let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes)).with_guessed_format().map_err(|e| e.to_string())?;
        if !matches!(reader.format(), Some(image::ImageFormat::Png | image::ImageFormat::Jpeg | image::ImageFormat::Gif | image::ImageFormat::Bmp)) {
            return Err("Choose a PNG, JPEG, BMP or GIF image.".into());
        }
        let mut limits = image::Limits::default();
        limits.max_image_width = Some(4096);
        limits.max_image_height = Some(4096);
        limits.max_alloc = Some(96 * 1024 * 1024);
        reader.limits(limits);
        let logo = reader.decode().map_err(|_| "Cannot read logo. Use an image up to 4096 × 4096.".to_owned())?;
        let logo = if logo.width() > 1024 || logo.height() > 512 { logo.thumbnail(1024, 512) } else { logo };
        let rgba = logo.into_rgba8();
        let size = [rgba.width() as usize, rgba.height() as usize];
        if size.contains(&0) {
            return Err("Empty logo.".into());
        }
        Ok(Self {
            position: Position::Header,
            opacity: 1.,
            width: 136.,
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            image: Arc::new(egui::ColorImage::from_rgba_unmultiplied(size, &rgba)),
        })
    }
}

#[derive(Clone)]
pub struct Story {
    pub title: String,
    pub subtitle: String,
    pub footer: String,
    pub mark: bool,
    pub logo: Option<Logo>,
    pub accent: Color32,
    pub glow: bool,
    pub spotlight: bool,
    pub captions: bool,
    pub names: bool,
    pub clock: Clock,
    pub milliseconds: bool,
    pub speed_badge: bool,
    pub counter: bool,
    pub progress: bool,
    pub show_offsets: bool,
    pub pace: Pace,
    pub fit: f32,
    pub rate: f32,
    pub seconds_per_step: f32,
    pub hold: f32,
    pub intro: bool,
    pub cues: Vec<Cue>,
    pub high_quality: bool,
    pub compact: bool,
}
impl Story {
    pub fn new(scene: &Scene) -> Self {
        Self {
            title: "Process lineage".into(),
            subtitle: "EXECUTION TIMELINE".into(),
            footer: String::new(),
            mark: true,
            logo: None,
            accent: theme::TRAIL,
            glow: true,
            spotlight: true,
            captions: true,
            names: false,
            clock: Clock::Relative,
            milliseconds: true,
            speed_badge: true,
            counter: true,
            progress: true,
            show_offsets: true,
            pace: Pace::Fit,
            fit: 12.,
            rate: 1.,
            seconds_per_step: 1.,
            hold: 2.5,
            intro: false,
            cues: vec![Cue::default(); scene.names.len()],
            high_quality: true,
            compact: false,
        }
    }

    pub(super) fn format(&self, gif: bool) -> (usize, usize, usize) {
        let fps = match (gif, self.high_quality) {
            (true, true) => 25,
            (true, false) => 20,
            (false, true) => 30,
            (false, false) => 24,
        };
        let (w, h) = match (gif, self.compact) {
            (true, true) => (960, 540),
            (false, false) => (1920, 1080),
            _ => (1280, 720),
        };
        (w, h, fps)
    }
    pub fn duration(&self, scene: &Scene) -> f32 {
        Schedule::build(scene, self).end
    }
    /// Styling may be reused explicitly within this window. Never reuse
    /// evidence-specific captions, names, absolute dates or step overrides.
    pub fn copy_design(&mut self, source: &Story) {
        self.mark = source.mark;
        self.logo = source.logo.clone();
        self.accent = source.accent;
        self.glow = source.glow;
        self.spotlight = source.spotlight;
        self.captions = source.captions;
        self.counter = source.counter;
        self.progress = source.progress;
        self.milliseconds = source.milliseconds;
        self.speed_badge = source.speed_badge;
        self.show_offsets = source.show_offsets;
        self.intro = source.intro;
        self.high_quality = source.high_quality;
        self.compact = source.compact;
    }
}

pub(super) struct Step {
    pub node: usize,
    pub begin: f32,
    pub arrival: f32,
    pub rate: Option<f64>,
}
pub(super) struct Schedule {
    pub steps: Vec<Step>,
    pub intro: f32,
    pub end: f32,
    pub timed: bool,
}
pub(super) struct Moment {
    pub count: usize,
    pub elapsed: Option<f64>,
    pub rate: Option<f64>,
    pub fraction: f32,
}
impl Schedule {
    pub fn build(scene: &Scene, s: &Story) -> Self {
        let n = scene.names.len();
        let mut order: Vec<_> = (0..n).collect();
        let timed = scene.first.is_some() && (0..n).all(|i| scene.elapsed[i].is_some() && scene.parents[i].is_none_or(|j| scene.elapsed[j] <= scene.elapsed[i]));
        if timed {
            order.sort_by(|&a, &b| scene.elapsed[a].partial_cmp(&scene.elapsed[b]).unwrap());
        }
        let gap = |pos: usize| if !timed || pos == 0 { 0. } else { scene.elapsed[order[pos]].unwrap() - scene.elapsed[order[pos - 1]].unwrap() };
        // Fit allocates a readable minimum to each event, plus more time to
        // larger gaps. Explicit transitions and pauses are independent.
        let intro = if s.intro { 2.0 } else { 0. };
        let lead = if n > 1 { 0.65 } else { 0. };
        let mut fixed = lead + s.hold;
        let mut weight = 0.;
        let score = |i| 1. + (gap(i).ln_1p() as f32 * 0.52).min(2.5);
        for (i, &node) in order.iter().enumerate() {
            let cue = &s.cues[node];
            fixed += cue.hold;
            if i > 0 {
                if let Some(t) = cue.travel {
                    fixed += t;
                } else {
                    weight += score(i);
                }
            }
        }
        let unit = ((s.fit - fixed) / weight.max(1.)).max(0.35);
        let mut now = intro;
        let mut steps = Vec::with_capacity(n);
        for (i, &node) in order.iter().enumerate() {
            let cue = &s.cues[node];
            let dt = gap(i);
            let travel = if i == 0 {
                0.
            } else {
                cue.travel.unwrap_or_else(|| match s.pace {
                    Pace::Fit => unit * score(i),
                    Pace::Rate if timed => (dt / s.rate as f64) as f32,
                    _ => s.seconds_per_step,
                })
            };
            let arrival = now + travel;
            let rate = (dt > 0. && travel > 0.).then(|| dt / travel as f64);
            steps.push(Step { node, begin: now, arrival, rate });
            now = arrival + cue.hold + if i == 0 { lead } else { 0. };
        }
        let end = if n == 1 && s.pace == Pace::Fit { intro + s.fit.max(s.hold + s.cues[0].hold) } else { now + s.hold };
        Self { steps, intro, end, timed }
    }
    pub fn at(&self, scene: &Scene, t: f32) -> Moment {
        let count = self.steps.partition_point(|step| step.arrival <= t);
        let from = &self.steps[count.saturating_sub(1)];
        let mut elapsed = if self.timed { scene.elapsed[from.node] } else { None };
        let mut rate = None;
        let mut fraction = 0.;
        if let Some(next) = self.steps.get(count).filter(|s| t >= s.begin && s.begin < s.arrival) {
            fraction = ((t - next.begin) / (next.arrival - next.begin)).clamp(0., 1.);
            rate = next.rate;
            if let Some(at) = elapsed {
                elapsed = Some(at + (scene.elapsed[next.node].unwrap() - at) * fraction as f64);
            }
        }
        Moment { count, elapsed, rate, fraction }
    }
}

pub(super) fn speed(rate: f64) -> String {
    let n = if rate >= 1e6 || rate < 0.0001 {
        format!("{rate:.2e}")
    } else {
        let digits = if rate >= 100. {
            1
        } else if rate >= 1. {
            2
        } else if rate >= 0.1 {
            3
        } else {
            5
        };
        format!("{rate:.digits$}").trim_end_matches('0').trim_end_matches('.').to_string()
    };
    format!("{n}×")
}

pub(super) fn clock(first: f64, offset: f64, mode: Clock, ms: bool) -> (String, String) {
    let ticks = |s: f64| (s * 1000.).floor() as i64;
    let (main, label, fraction) = if mode == Clock::Utc {
        let time = ticks(first + offset);
        let Some(dt) = chrono::DateTime::from_timestamp_millis(time) else { return ("—".into(), "UNKNOWN".into()) };
        (dt.format("%H:%M:%S").to_string(), dt.format("%Y-%m-%d   UTC").to_string(), time.rem_euclid(1000))
    } else {
        let t = ticks(offset.max(0.));
        let whole = t / 1000;
        (format!("{:02}:{:02}:{:02}", whole / 3600, whole / 60 % 60, whole % 60), "ELAPSED".into(), t % 1000)
    };
    (if ms { format!("{main}.{fraction:03}") } else { main }, label)
}
