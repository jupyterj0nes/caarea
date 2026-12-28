//! A client-facing extract of the selected process. The preview and encoder
//! use the same scene. Neither receives the desktop, inspector or evidence paths.
use super::{
    data::{self, Host, Row},
    fx, short, theme,
};
use egui::{vec2, Align2 as A, Painter, Pos2, Rect, Stroke};
use softwin::soft::{BufferMutRef, ColorFieldOrder, EguiSoftwareRender};
use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
    sync::mpsc::{self, Receiver},
};

mod paint;
mod story;
mod studio;
use story::Schedule;
pub use story::{Clock, Cue, Logo, Pace, Position, Story};
pub use studio::Preview;
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pass {
    Palette,
    Gif,
    Mp4,
}

const ANCESTORS: usize = 3;
const CHILDREN: usize = 4;
#[derive(Clone, Debug)]
pub struct Scene {
    names: Vec<String>,
    focus: usize,
    parents: Vec<Option<usize>>,
    depth: Vec<usize>,
    first: Option<f64>,
    elapsed: Vec<Option<f64>>,
    omitted: usize,
    inferred: bool,
}
impl Scene {
    /// Follow the resolved process links, never a global search for matching basenames.
    pub fn from_focus(host: &Host, rows: &[Row], focus: usize) -> Option<Self> {
        let start = host.procs.get(focus)?;
        let mut path = vec![focus];
        let mut parent = start.parent;
        while let Some(ix) = parent {
            if path.len() > ANCESTORS || path.contains(&ix) {
                break;
            }
            path.push(ix);
            parent = host.procs.get(ix)?.parent;
        }
        path.reverse();
        let center = path.len() - 1;
        let mut parents: Vec<_> = (0..path.len()).map(|i| i.checked_sub(1)).collect();
        let mut depth: Vec<_> = (0..path.len()).collect();
        let mut omitted = 0;
        let mut leaves = 1;
        let mut current = center;
        // Breadth first, with a fixed reading budget. Boundaries count only
        // immediate links left out, not an estimate of the missing subtree.
        while current < path.len() {
            let proc = host.procs.get(path[current])?;
            let capacity = if depth[current] - center < 3 { CHILDREN.min(15 - path.len()).min(9 - leaves) } else { 0 };
            let showing = proc.children.len().min(capacity);
            omitted += proc.children.len() - showing;
            leaves += showing.saturating_sub(1);
            for &idx in proc.children.iter().take(showing) {
                if path.contains(&idx) || host.procs.get(idx)?.parent != Some(path[current]) {
                    return None;
                }
                path.push(idx);
                parents.push(Some(current));
                depth.push(depth[current] + 1);
            }
            current += 1;
        }
        let first = host.procs[path[0]].start;
        let elapsed = path
            .iter()
            .map(|&ix| {
                let dt = host.procs[ix].start - first;
                (!host.guessed && first.is_finite() && dt.is_finite() && dt >= 0.).then_some(dt)
            })
            .collect();
        let mut names = Vec::new();
        for i in path {
            let name = rows.get(host.procs.get(i)?.row)?.name();
            names.push(short(name, 19));
        }
        Some(Self { names, first: (!host.guessed && first.is_finite()).then_some(first), focus: center, omitted, parents, depth, elapsed, inferred: host.guessed })
    }

    fn label(&self, i: usize, names: bool) -> String {
        if names && !self.names[i].is_empty() {
            self.names[i].clone()
        } else {
            format!("Process {:02}", i + 1)
        }
    }

    pub fn paint(&self, p: &Painter, area: Rect, seconds: f32, names: bool) {
        let mut story = Story::new(self);
        story.names = names;
        self.paint_story(p, area, seconds, &story);
    }

    pub fn export(&self, path: &Path, names: bool) -> Result<(), String> {
        let mut story = Story::new(self);
        story.names = names;
        self.export_story(path, &story)
    }

    /// Write to a private staging file. Publish only a finished file, without replacing an existing one.
    pub fn export_story(&self, path: &Path, story: &Story) -> Result<(), String> {
        self.render(path, story, |_, _| {})
    }
    fn render(&self, path: &Path, story: &Story, progress: impl Fn(usize, usize)) -> Result<(), String> {
        if story.cues.len() != self.names.len() {
            return Err("Use a story for this process tree.".into());
        }
        let duration = story.duration(self);
        if !duration.is_finite() || !(0.5..=180.).contains(&duration) {
            return Err("Select Fit or adjust the pace for a video up to 180 seconds.".into());
        }
        let path = std::path::absolute(path).map_err(|e| e.to_string())?;
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or_default().to_ascii_lowercase();
        if !matches!(ext.as_str(), "gif" | "mp4") {
            return Err("Choose a GIF or MP4 filename.".into());
        }
        if path.exists() {
            return Err("This file exists. Choose a new filename.".into());
        }
        let dir = data::temp_beside(&path, "export");
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir).map_err(|e| e.to_string())?;
        let stage = dir.join(format!("tree.{ext}"));
        // Use the same palette throughout the GIF. Sample the movie in a
        // bounded first pass so FFmpeg never needs to buffer the whole video.
        let palette = dir.join("palette.png");
        let result = if ext == "gif" {
            self.encode(&palette, story, Pass::Palette, |_, _| {}).and_then(|()| self.encode(&stage, story, Pass::Gif, progress))
        } else {
            self.encode(&stage, story, Pass::Mp4, progress)
        };
        let result = result.and_then(|()| {
            // Prefer an atomic publish. Removable media can lack hard links.
            match std::fs::hard_link(&stage, &path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err("Choose a new filename.".into()),
                Err(_) => {
                    let mut source = std::fs::File::open(&stage).map_err(|e| e.to_string())?;
                    let mut dest = std::fs::File::create_new(&path).map_err(|e| e.to_string())?;
                    let result = std::io::copy(&mut source, &mut dest).and_then(|_| dest.sync_all());
                    drop(dest);
                    if result.is_err() {
                        let _ = std::fs::remove_file(&path);
                    }
                    result.map_err(|e| e.to_string())
                }
            }
        });
        let _ = std::fs::remove_file(palette);
        let _ = std::fs::remove_file(stage);
        let _ = std::fs::remove_dir(dir);
        result
    }

    fn encode(&self, path: &Path, story: &Story, pass: Pass, progress: impl Fn(usize, usize)) -> Result<(), String> {
        let (w, h, fps) = story.format(pass != Pass::Mp4);
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut cpu = EguiSoftwareRender::new(ColorFieldOrder::Rgba);

        let mut pixels = vec![[0, 0, 0, 255]; w * h];
        // A Finder launch on macOS often omits Homebrew from PATH.
        #[cfg(target_os = "macos")]
        let encoder = ["/opt/homebrew/bin/ffmpeg", "/usr/local/bin/ffmpeg"].into_iter().find(|p| Path::new(p).is_file()).unwrap_or("ffmpeg");
        #[cfg(not(target_os = "macos"))]
        let encoder = "ffmpeg";
        let mut cmd = Command::new(encoder);
        cmd.args(["-nostdin", "-v", "error", "-n", "-f", "rawvideo", "-pix_fmt", "rgba", "-s", &format!("{w}x{h}"), "-r", &fps.to_string(), "-i", "pipe:0"]);
        match pass {
            Pass::Palette => {
                cmd.args(["-vf", "palettegen=stats_mode=diff", "-frames:v", "1", "-update", "1"]);
            }
            Pass::Gif => {
                cmd.arg("-i").arg(path.with_file_name("palette.png")).args([
                    "-filter_complex",
                    "[0:v][1:v]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle",
                    "-loop",
                    "0",
                ]);
            }
            Pass::Mp4 => {
                cmd.args(["-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", if story.high_quality { "16" } else { "22" }, "-movflags", "+faststart"]);
            }
        }
        cmd.args(["-an", "-map_metadata", "-1"]);
        let mut child = cmd
            .arg(path)
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("FFmpeg is needed for animation export. Check your PATH. {e}"))?;
        let mut pipe = child.stdin.take().unwrap();
        let errors = child.stderr.take().unwrap();
        let reader = std::thread::spawn(move || {
            use std::io::Read;
            let mut s = String::new();
            let _ = errors.take(8192).read_to_string(&mut s);
            s
        });
        let rect = Rect::from_min_size(Pos2::ZERO, vec2(w as f32, h as f32));
        let mut result = Ok(());
        let schedule = Schedule::build(self, story);
        let frames = (schedule.end * fps as f32).round() as usize;
        let samples = if pass == Pass::Palette { frames.min(48) } else { frames };
        for sample in 0..samples {
            let frame = sample * (frames - 1) / (samples - 1);
            let time = frame as f32 / fps as f32;
            let input = egui::RawInput { screen_rect: Some(rect), time: Some(time as f64), ..Default::default() };
            let out = ctx.run_ui(input, |ui| self.draw(ui.painter(), rect, time, story, &schedule));
            let shapes = ctx.tessellate(out.shapes, out.pixels_per_point);
            cpu.render(&mut BufferMutRef::new(&mut pixels, w, h), &shapes, &out.textures_delta, out.pixels_per_point);
            if frame % 5 == 0 || frame + 1 == frames {
                progress(frame + 1, frames);
            }
            if let Err(e) = pipe.write_all(pixels.as_flattened()) {
                result = Err(e.to_string());
                break;
            }
        }
        drop(pipe);
        let status = child.wait().map_err(|e| e.to_string())?;
        let error = reader.join().unwrap_or_default();
        if !status.success() {
            return Err(format!("FFmpeg could not finish. {}", short(error.trim(), 220)));
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::data::Proc;
    fn scene_fixture() -> (Host, Vec<Row>) {
        let mut h = Host::default();
        let mut rows = vec![];
        for i in 0usize..10 {
            let parent = i.checked_sub(1usize).map(|p| p.min(4));
            h.procs.push(Proc { row: i, parent, parent_exited: false, children: Vec::new(), start: i as f64, end: None, ghost: None, session: None });
            if let Some(p) = parent {
                h.procs[p].children.push(i);
            }
            rows.push(Row { process: format!(r"C:\secret\app{i}.exe").into(), user: "hidden-account".into(), cmd: "hidden-command".into(), ..Default::default() });
        }
        (h, rows)
    }

    #[test]
    fn presentation_bounds_the_tree_and_hides_names_by_default() {
        let (h, rows) = scene_fixture();
        let s = Scene::from_focus(&h, &rows, 4).unwrap();
        assert_eq!((s.focus, s.omitted, s.names.len()), (3, 1, 8));
        assert_eq!(s.label(s.focus, true), "app4.exe");
        assert_eq!(s.label(0, true), "app1.exe");
        assert!(!format!("{s:?}").contains("hidden") && !format!("{s:?}").contains("secret"));
        let preview = Preview::new(s, 0.);
        assert_eq!(preview.scene.label(3, preview.story.names), "Process 04");
        assert!(Scene::from_focus(&h, &rows, 10).is_none());
    }
    #[test]
    fn presentation_walks_three_generations_and_rejects_broken_links() {
        let (mut h, rows) = scene_fixture();
        let s = Scene::from_focus(&h, &rows, 0).unwrap();
        assert_eq!(s.depth, [0, 1, 2, 3]);
        assert_eq!(s.elapsed, [Some(0.), Some(1.), Some(2.), Some(3.)]);
        assert_eq!(s.parents, [None, Some(0), Some(1), Some(2)]);
        assert_eq!(s.omitted, 1);
        h.procs[3].parent = Some(0);
        assert!(Scene::from_focus(&h, &rows, 0).is_none());
    }

    #[test]
    fn single_nodes_and_inference_are_preserved_and_existing_files_are_safe() {
        let (mut h, rows) = scene_fixture();
        h.guessed = true;
        h.procs[0].children.clear();
        let s = Scene::from_focus(&h, &rows, 0).unwrap();
        assert!(s.inferred);
        assert_eq!(s.names.len(), 1);
        let file = std::env::temp_dir().join(format!("caarea-no-replace-{}.mp4", std::process::id()));
        let mut original = std::fs::File::create_new(&file).unwrap();
        original.write_all(b"keep").unwrap();
        drop(original);
        assert!(s.export(&file, false).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"keep");
        std::fs::remove_file(file).unwrap();
    }

    #[test]
    fn playback_uses_recorded_order_and_real_interval_rates() {
        let (mut h, rows) = scene_fixture();
        // Reorder two siblings without changing parent links.
        h.procs[5].start = 8.;
        h.procs[8].start = 5.;
        let scene = Scene::from_focus(&h, &rows, 4).unwrap();
        let mut s = Story::new(&scene);
        let plan = Schedule::build(&scene, &s);
        assert!(plan.timed);
        assert!((plan.end - 12.).abs() < 0.0001);
        assert_eq!(plan.steps.iter().map(|s| s.node).collect::<Vec<_>>(), [0, 1, 2, 3, 7, 5, 6, 4]);
        s.pace = Pace::Rate;
        s.rate = 4.;
        s.cues[1].hold = 1.5;
        s.cues[2].travel = Some(2.);
        let plan = Schedule::build(&scene, &s);
        assert_eq!(plan.steps[1].rate, Some(4.));
        assert_eq!(plan.steps[2].rate, Some(0.5));
        assert_eq!(plan.at(&scene, plan.steps[1].arrival + 0.5).rate, None);
        let sample = plan.at(&scene, plan.steps[2].begin + 1.);
        assert!((sample.elapsed.unwrap() - 1.5).abs() < 0.0001);
        assert_eq!(sample.rate, Some(0.5));
        assert_eq!(plan.at(&scene, plan.end).count, scene.names.len());
        assert_eq!(plan.at(&scene, plan.end).rate, None);
    }

    #[test]
    fn no_clock_on_inferred_or_invalid_sequences_and_no_false_rate_on_ties() {
        let (mut h, rows) = scene_fixture();
        h.procs[1].start = h.procs[0].start;
        let scene = Scene::from_focus(&h, &rows, 0).unwrap();
        let plan = Schedule::build(&scene, &Story::new(&scene));
        assert!(plan.timed);
        assert!(plan.steps[1].rate.is_none());
        for (inferred, start) in [(true, 1.), (false, 2.5), (false, f64::NAN)] {
            h.guessed = inferred;
            h.procs[1].start = start;
            let scene = Scene::from_focus(&h, &rows, 0).unwrap();
            let plan = Schedule::build(&scene, &Story::new(&scene));
            assert!(!plan.timed);
            assert!(plan.at(&scene, 1.2).elapsed.is_none());
            assert!(plan.steps.iter().all(|s| s.rate.is_none()));
        }
    }

    #[test]
    fn clock_handles_midnight_and_reports_subsecond_changes() {
        assert_eq!(story::clock(86399.75, 0.5, Clock::Utc, true), ("00:00:00.250".into(), "1970-01-02   UTC".into()));
        assert_eq!(story::clock(0., 90000.25, Clock::Relative, true).0, "25:00:00.250");
        assert_eq!(story::speed(10.), "10×");
        assert_eq!(story::speed(0.003), "0.003×");
        assert_eq!(story::speed(0.25), "0.25×");
    }

    #[test]
    fn design_reuse_cannot_copy_sensitive_content() {
        let (h, rows) = scene_fixture();
        let scene = Scene::from_focus(&h, &rows, 0).unwrap();
        let mut s = Story::new(&scene);
        s.title = "Private".into();
        s.footer = "Account".into();
        s.clock = Clock::Utc;
        s.names = true;
        s.cues[1].caption = "Investigation".into();
        s.accent = theme::EMBER;
        let mut second = Story::new(&scene);
        second.copy_design(&s);
        assert_eq!(second.title, "Process lineage");
        assert!(second.footer.is_empty() && second.cues[1].caption.is_empty());
        assert!(!second.names);
        assert_eq!(second.clock, Clock::Relative);
        assert_eq!(second.accent, theme::EMBER);
        assert!(Logo::load(Path::new("resources/caarea_icon.png")).is_ok());
        assert!(Logo::load(Path::new("Cargo.toml")).is_err());
    }

    #[test]
    fn excessive_duration_is_rejected_before_starting_an_encoder() {
        let (h, rows) = scene_fixture();
        let scene = Scene::from_focus(&h, &rows, 0).unwrap();
        let mut s = Story::new(&scene);
        s.pace = Pace::Rate;
        s.rate = 0.01;
        assert!(scene.export_story(Path::new("excessive.mp4"), &s).unwrap_err().contains("180 seconds"));
    }

    #[test]
    fn editor_keeps_the_save_actions_below_other_controls_on_small_screens() {
        let (h, rows) = scene_fixture();
        for (width, height) in [(640., 480.), (1366., 768.)] {
            let scene = Scene::from_focus(&h, &rows, 0).unwrap();
            let mut editor = Preview::new(scene, 0.);
            let ctx = egui::Context::default();
            theme::apply(&ctx);
            let area = Rect::from_min_size(Pos2::ZERO, vec2(width, height));
            for i in 0..4 {
                let t = i as f64 / 30.;
                let input = egui::RawInput { screen_rect: Some(area), time: Some(t), ..Default::default() };
                let mut out = ctx.run_ui(input, |_| {
                    assert!(editor.show(&ctx, t, false));
                });
                // Headless layout test, no renderer to consume uploaded textures.
                out.textures_delta.clear();
                if i < 3 {
                    continue;
                }
                let mut save = None;
                let mut tabs = None;
                for shape in out.shapes {
                    if let egui::Shape::Text(g) = shape.shape {
                        let label = g.galley.job.text.as_str();
                        assert!(!label.contains("hidden-account") && !label.contains("hidden-command"));
                        assert!(!label.contains("app1.exe"));
                        let bounds = Rect::from_min_size(g.pos, g.galley.size());
                        match label {
                            "Save MP4" => save = Some(bounds),
                            "Design" => tabs = Some(bounds),
                            _ => {}
                        }
                    }
                }
                let save = save.unwrap();
                assert!(area.contains_rect(save));
                assert!(save.top() > tabs.unwrap().bottom() + 55.);
            }
        }
    }

    #[test]
    fn manual_speed_and_fit_cover_short_and_long_cases() {
        let (h, rows) = scene_fixture();
        let scene = Scene::from_focus(&h, &rows, 0).unwrap();
        let mut s = Story::new(&scene);
        s.intro = true;
        s.pace = Pace::Steps;
        s.seconds_per_step = 2.;
        let plan = Schedule::build(&scene, &s);
        assert!(plan.at(&scene, 1.).count == 0);
        assert_eq!(plan.at(&scene, 2.).count, 1);
        assert_eq!(plan.at(&scene, 3.).rate, Some(0.5));
        s.pace = Pace::Fit;
        s.fit = 20.;
        assert!((s.duration(&scene) - 22.).abs() < 0.0001);
        s.compact = true;
        s.high_quality = false;
        assert_eq!(s.format(true), (960, 540, 20));
        assert_eq!(s.format(false), (1280, 720, 24));
    }

    #[test]
    #[ignore = "requires FFmpeg with libx264 and ffprobe"]
    fn both_exports_are_silent_animated_files() {
        let (h, rows) = scene_fixture();
        let scene = Scene::from_focus(&h, &rows, 3).unwrap();
        for (ext, codec, width, height, count) in [("gif", "gif", 1280, 720, "300"), ("mp4", "h264", 1920, 1080, "360")] {
            let dir = std::env::temp_dir();
            let file = dir.join(format!("caarea-test-tree-{}.{}", std::process::id(), ext));
            assert!(!file.exists());
            scene.export(&file, false).unwrap();
            let probe = Command::new("ffprobe").args(["-v", "error", "-count_frames", "-show_streams", "-of", "json"]).arg(&file).output().unwrap();
            std::fs::remove_file(file).unwrap();
            assert!(probe.status.success() && probe.stderr.is_empty());
            let details: serde_json::Value = serde_json::from_slice(&probe.stdout).unwrap();
            let streams = details["streams"].as_array().unwrap();
            assert_eq!(streams.len(), 1);
            let video = &streams[0];
            assert_eq!(video["codec_name"], codec);
            assert_eq!(video["width"], width);
            assert_eq!(video["height"], height);
            assert_eq!(video["nb_read_frames"], count);
            assert_eq!(video["duration"], "12.000000");
        }
    }
}
