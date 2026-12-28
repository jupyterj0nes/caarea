//! Interactive editor. Content from the evidence never enters a reusable style.
use super::*;
use egui::{Button, Color32, RichText, Slider, TextEdit, Ui};
use theme::*;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Page {
    Design,
    Timing,
    Steps,
    Output,
}
enum Update {
    Frames(usize, usize),
    Done(Result<(), String>),
}
pub struct Preview {
    pub(super) scene: Scene,
    pub story: Story,
    page: Page,
    step: usize,
    origin: f64,
    playing: bool,
    position: f32,
    result: String,
    job: Option<Receiver<Update>>,
}
fn section(ui: &mut Ui, label: &str) {
    ui.add_space(6.);
    ui.label(RichText::new(label).font(strong(11.5)).color(SNOW).extra_letter_spacing(1.));
}
fn field(ui: &mut Ui, value: &mut String, label: &str, max: usize) {
    ui.add(TextEdit::singleline(value).hint_text(label).char_limit(max).desired_width(f32::INFINITY).margin(egui::Margin::symmetric(8, 5)));
}
impl Preview {
    pub fn new(scene: Scene, now: f64) -> Self {
        Self { story: Story::new(&scene), scene, page: Page::Design, step: 0, origin: now, playing: false, position: 0., result: String::new(), job: None }
    }

    fn design(&mut self, ui: &mut Ui) {
        let s = &mut self.story;
        section(ui, "TITLE  /  SUBTITLE  /  FOOTER");
        field(ui, &mut s.title, "Title", 52);
        field(ui, &mut s.subtitle, "Subtitle", 64);
        field(ui, &mut s.footer, "Client, team or classification", 72);
        section(ui, "BRANDING");
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut s.mark, "CAAREA");
            if ui.button(if s.logo.is_none() { "Add logo…" } else { "Replace…" }).clicked() {
                if let Some(path) = rfd::FileDialog::new().add_filter("Logo", &["png", "jpg", "jpeg", "bmp", "gif"]).pick_file() {
                    match Logo::load(&path) {
                        Ok(logo) => {
                            s.logo = Some(logo);
                            self.result.clear();
                        }
                        Err(error) => self.result = error,
                    }
                }
            }
            if s.logo.is_some() && ui.button("Remove").clicked() {
                s.logo = None;
            }
        });
        if let Some(logo) = &mut s.logo {
            ui.horizontal_wrapped(|ui| {
                for (id, label) in [(Position::Header, "Header"), (Position::Footer, "Footer"), (Position::Watermark, "Watermark")] {
                    ui.selectable_value(&mut logo.position, id, label);
                }
            });
            ui.add(Slider::new(&mut logo.width, 56.0..=210.).text("Logo size"));
            ui.add(Slider::new(&mut logo.opacity, 0.05..=1.).text("Opacity"));
        }
        section(ui, "ACCENT");
        ui.horizontal_wrapped(|ui| {
            for color in [TRAIL, SNOW, DUSK, HEATHER, EMBER, BROOM] {
                let b = Button::new("").fill(color).corner_radius(10).min_size(vec2(22., 22.)).stroke(Stroke::new(if s.accent == color { 2. } else { 0. }, WOOL));
                if ui.add(b).clicked() {
                    s.accent = color;
                }
            }
            let mut rgb = [s.accent.r(), s.accent.g(), s.accent.b()];
            if ui.color_edit_button_srgb(&mut rgb).changed() {
                s.accent = Color32::from_rgb(rgb[0], rgb[1], rgb[2]);
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut s.glow, "Glow");
            ui.checkbox(&mut s.spotlight, "Focus path");
            ui.checkbox(&mut s.intro, "Intro");
        });
        ui.add_space(6.);
        let key = egui::Id::unique("process-movie-design");
        ui.horizontal_wrapped(|ui| {
            if ui
                .button("Keep style")
                .on_hover_text("Keep the logo, colours and layout in this window. Captions, titles and privacy settings stay with this tree.")
                .clicked()
            {
                let mut style = Story::new(&self.scene);
                style.copy_design(s);
                ui.ctx().data_mut(|d| d.insert_temp(key, style));
                self.result = "Style available in this window.".into();
            }
            let style = ui.ctx().data(|d| d.get_temp::<Story>(key));
            if ui.add_enabled(style.is_some(), Button::new("Apply style")).clicked() {
                if let Some(saved) = style {
                    s.copy_design(&saved);
                }
            }
            if ui.button("Clear style").clicked() {
                ui.ctx().data_mut(|d| d.remove::<Story>(key));
                self.result = "Saved style cleared.".into();
            }
        });
    }

    fn timing(&mut self, ui: &mut Ui, plan: &Schedule) {
        let s = &mut self.story;
        section(ui, "EVIDENCE CLOCK");
        if plan.timed {
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut s.clock, Clock::Relative, "Elapsed");
                ui.selectable_value(&mut s.clock, Clock::Utc, "UTC date & time");
                ui.selectable_value(&mut s.clock, Clock::Hidden, "Off");
            });
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut s.milliseconds, "Milliseconds");
                ui.checkbox(&mut s.speed_badge, "Speed ×");
            });
            if s.clock == Clock::Utc {
                ui.colored_label(EMBER, "The export shows the original UTC date and time.");
            }
        } else {
            ui.colored_label(DIM, "Timing unavailable. The tree follows ancestry without a clock or time multiplier.");
        }
        section(ui, "PLAYBACK");
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut s.pace, Pace::Fit, "Fit");
            if plan.timed {
                ui.selectable_value(&mut s.pace, Pace::Rate, "Fixed speed");
            }
            ui.selectable_value(&mut s.pace, Pace::Steps, "Per step");
        });
        match s.pace {
            Pace::Fit => {
                ui.horizontal_wrapped(|ui| {
                    for n in [12, 20, 30, 60] {
                        ui.selectable_value(&mut s.fit, n as f32, format!("{n} s"));
                    }
                });
                ui.add(Slider::new(&mut s.fit, 6.0..=120.).step_by(0.1).text("Target (s)"));
                ui.colored_label(DIM, "Slows down bursts and compresses long gaps. Titles, holds and step overrides can extend the target.");
            }
            Pace::Rate => {
                ui.horizontal_wrapped(|ui| {
                    for rate in [0.25, 1., 2., 5., 10., 60., 600.] {
                        ui.selectable_value(&mut s.rate, rate, story::speed(rate as f64));
                    }
                });
                ui.add(Slider::new(&mut s.rate, 0.01..=86400.).logarithmic(true).suffix("×"));
                ui.colored_label(DIM, "Evidence seconds per video second. Short gaps may share a frame.");
            }
            Pace::Steps => {
                ui.add(Slider::new(&mut s.seconds_per_step, 0.3..=6.).step_by(0.1).text("Seconds"));
                ui.colored_label(DIM, "One interval per process. The badge shows the actual speed of each clock change.");
            }
        }
        ui.add(Slider::new(&mut s.hold, 1.0..=12.).step_by(0.5).text("End hold (s)"));
        section(ui, "ON SCREEN");
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut s.captions, "Captions");
            ui.checkbox(&mut s.counter, "Count");
            ui.checkbox(&mut s.progress, "Time bar");
            ui.checkbox(&mut s.show_offsets, "Node offsets");
        });
    }

    fn steps(&mut self, ui: &mut Ui, plan: &Schedule) {
        section(ui, "SELECT AN EVENT");
        ui.horizontal_wrapped(|ui| {
            for (ix, step) in plan.steps.iter().enumerate() {
                if ui.selectable_value(&mut self.step, ix, format!("{:02}", ix + 1)).clicked() {
                    self.position = step.arrival;
                    self.playing = false;
                }
            }
        });
        let step = &plan.steps[self.step];
        let node = step.node;
        ui.label(
            RichText::new(if self.story.names && !self.scene.names[node].is_empty() {
                self.scene.label(node, true)
            } else {
                format!("Process {:02}", self.step + 1)
            })
            .font(mono(15.))
            .color(WOOL),
        );
        ui.colored_label(DIM, format!("At {:.2} s    {}", step.arrival, step.rate.map(story::speed).unwrap_or_default()));
        let cue = &mut self.story.cues[node];
        section(ui, "EVENT CAPTION");
        field(ui, &mut cue.caption, "Use parent → child", 74);
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled(!cue.alert, egui::Checkbox::new(&mut cue.emphasize, "Emphasize in amber"));
            ui.checkbox(&mut cue.alert, "Alert").on_hover_text("Mark this step as an alert in the export. This does not change the event verdict.");
        });
        if !self.story.captions {
            ui.checkbox(&mut self.story.captions, "Show captions");
        }
        section(ui, "TIMING");
        if self.step > 0 {
            let mut own = cue.travel.is_some();
            if ui.checkbox(&mut own, "Override incoming interval").changed() {
                cue.travel = own.then_some((step.arrival - step.begin).clamp(0.3, 12.));
            }
            if let Some(secs) = cue.travel.as_mut() {
                ui.add(Slider::new(secs, 0.3..=12.).step_by(0.01).text("Seconds"));
            }
        }
        ui.add(Slider::new(&mut cue.hold, 0.0..=8.).step_by(0.25).text("Pause (s)"));
        if ui.button("Reset this step").clicked() {
            *cue = Cue::default();
        }
    }

    fn output(&mut self, ui: &mut Ui) {
        let s = &mut self.story;
        section(ui, "FRAME SIZE");
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut s.compact, false, "Full size");
            ui.selectable_value(&mut s.compact, true, "Compact");
        });
        section(ui, "QUALITY");
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut s.high_quality, true, "High");
            ui.selectable_value(&mut s.high_quality, false, "Balanced");
        });
        section(ui, "EXPORT SETTINGS");
        for gif in [false, true] {
            let (w, h, fps) = s.format(gif);
            ui.label(RichText::new(format!("{}   {w} × {h}   {fps} fps", if gif { "GIF" } else { "MP4" })).font(mono(13.)));
        }
        ui.add_space(6.);
        ui.colored_label(DIM, "MP4 uses H.264. GIF loops. Both are silent and rendered locally with FFmpeg.");
        section(ui, "PRIVACY CHECK");
        ui.label("The export excludes hosts, accounts, paths, command lines and process IDs.");
        if s.names || s.clock == Clock::Utc || s.logo.is_some() || !s.footer.is_empty() || s.cues.iter().any(|c| !c.caption.is_empty()) {
            ui.colored_label(EMBER, "Review visible names, dates, text and logos before sharing.");
        }
    }

    fn save(&mut self, ext: &str) {
        let suffix = ext.to_ascii_lowercase();
        let Some(mut path) = rfd::FileDialog::new().add_filter(ext, &[suffix.as_str()]).set_file_name(format!("process-tree.{suffix}")).save_file() else {
            return;
        };
        if path.extension().is_none() {
            path.set_extension(&suffix);
        }
        if !path.extension().is_some_and(|s| s.eq_ignore_ascii_case(&suffix)) {
            self.result = format!("Choose a .{suffix} filename.");
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.job = Some(rx);
        self.result = format!("Rendering {ext}…");
        let story = self.story.clone();
        let scene = self.scene.clone();
        std::thread::spawn(move || {
            let result = scene.render(&path, &story, |i, n| {
                let _ = tx.send(Update::Frames(i, n));
            });
            let _ = tx.send(Update::Done(result));
        });
    }

    fn controls(&mut self, ui: &mut Ui, time: f64, plan: &Schedule) {
        ui.horizontal(|ui| {
            if ui.button("Replay").clicked() {
                self.origin = time;
                self.position = 0.;
                self.playing = true;
                ui.ctx().request_repaint();
            }
            if ui.button(if self.playing { "Pause" } else { "Play" }).clicked() {
                self.playing = !self.playing;
                ui.ctx().request_repaint();
                if self.position >= plan.end {
                    self.position = 0.;
                }
                self.origin = time - self.position as f64;
            }
            ui.spacing_mut().slider_width = (ui.available_width() - 136.).max(60.);
            if ui.add(Slider::new(&mut self.position, 0.0..=plan.end).show_value(false)).changed() {
                self.playing = false;
            }
            ui.label(RichText::new(format!("{:.1} / {:.1} s", self.position, plan.end)).font(mono(12.)).color(SNOW));
        });
    }

    pub fn show(&mut self, ctx: &egui::Context, time: f64, _motion: bool) -> bool {
        if let Some(job) = &self.job {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
            loop {
                match job.try_recv() {
                    Ok(Update::Frames(i, n)) => self.result = format!("Rendering   {}%    ·    {i} / {n} frames", 100 * i / n),
                    Err(mpsc::TryRecvError::Empty) => break,
                    other => {
                        self.result = match other {
                            Ok(Update::Done(Ok(()))) => "Animation saved.".into(),
                            Ok(Update::Done(Err(e))) => e,
                            _ => "The export stopped.".into(),
                        };
                        self.job = None;
                        break;
                    }
                }
            }
        }
        let mut open = true;
        let size = ctx.content_rect().size();
        let wide = size.x >= 790.;
        let width = (size.x - 66.).clamp(275., 1310.);
        let side = if wide { 317. } else { 0. };
        let film = (width - side).min(((size.y - if wide { 308. } else { 352. }) * 16. / 9.).max(258.));
        let height = film * 9. / 16.;
        let mut plan = Schedule::build(&self.scene, &self.story);
        if self.playing {
            self.position = ((time - self.origin) as f32).clamp(0., plan.end);
            self.playing = self.position < plan.end;
            if self.playing {
                ctx.request_repaint();
            }
        } else {
            self.position = self.position.min(plan.end);
        }
        egui::Modal::new(egui::Id::unique("client-preview")).show(ctx, |ui| {
            ui.set_width((film + side).max(if wide { 0. } else { width.min(460.) }));
            ui.horizontal(|ui| {
                ui.heading("Process tree studio");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.colored_label(TRAIL, format!("{:.1} s   /   {} processes", plan.end, self.scene.names.len()));
                });
            });
            ui.add_space(5.);
            let settings_h = if wide { height + 37. } else { (size.y - height - 194.).clamp(122., 326.) };
            let settings_w = if wide { side - 15. } else { ui.available_width() };
            let start = ui.cursor().min;
            let screen = Rect::from_min_size(start + vec2(if wide { 0. } else { (ui.available_width() - film) * 0.5 }, 0.), vec2(film, height));
            let settings = Rect::from_min_size(if wide { screen.right_top() + vec2(15., 0.) } else { start + vec2(0., height + 39.) }, vec2(settings_w, settings_h));
            ui.allocate_space(vec2(ui.available_width(), settings.bottom() - start.y));
            let position_before = plan.steps[self.step].arrival;
            ui.add_enabled_ui(self.job.is_none(), |ui| {
                ui.scope_builder(egui::UiBuilder::new().max_rect(settings), |ui| {
                    ui.set_width(settings_w);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 3.;
                        for (id, label) in [(Page::Design, "Design"), (Page::Timing, "Timing"), (Page::Steps, "Steps"), (Page::Output, "Output")] {
                            ui.selectable_value(&mut self.page, id, label);
                        }
                    });
                    ui.separator();
                    egui::ScrollArea::vertical().id_salt(("editor", self.page)).max_height((settings_h - 41.).max(55.)).show(ui, |ui| {
                        ui.set_width(settings_w - 12.);
                        match self.page {
                            Page::Design => self.design(ui),
                            Page::Timing => self.timing(ui, &plan),
                            Page::Steps => self.steps(ui, &plan),
                            Page::Output => self.output(ui),
                        }
                    });
                });
            });
            plan = Schedule::build(&self.scene, &self.story);
            if self.page == Page::Steps && !self.playing && (self.position - position_before).abs() < 0.0001 {
                self.position = plan.steps[self.step].arrival;
            }
            self.scene.draw(ui.painter(), screen, self.position.min(plan.end), &self.story, &plan);
            ui.scope_builder(
                egui::UiBuilder::new().max_rect(Rect::from_min_size(start + vec2(0., height + 7.), vec2(if wide { film } else { ui.available_width() }, 29.))),
                |ui| {
                    self.controls(ui, time, &plan);
                },
            );
            // The controls belong below the canvas, above the settings on
            // narrow screens. Reserve the full editor before the save row.
            if !wide {
                ui.add_space((settings.bottom() - ui.cursor().min.y).max(0.));
            }
            ui.separator();
            let valid = plan.end <= 180.;
            ui.add_enabled_ui(self.job.is_none(), |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut self.story.names, "Show executable names");
                    if wide {
                        ui.colored_label(DIM, "Hosts, accounts and commands hidden");
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    for ext in ["MP4", "GIF"] {
                        let (w, h, fps) = self.story.format(ext == "GIF");
                        let b = Button::new(RichText::new(format!("Save {ext}")).color(if ext == "MP4" { INK_DEEP } else { TRAIL }).font(strong(13.)))
                            .fill(if ext == "MP4" { TRAIL } else { TRAIL_DEEP })
                            .min_size(vec2(90., 28.));
                        if ui.add_enabled(valid, b).on_hover_text(format!("{w} × {h}  /  {fps} fps  /  Requires FFmpeg")).clicked() {
                            self.save(ext);
                        }
                    }
                    if ui.button("Close").clicked() {
                        open = false;
                    }
                });
            });
            if !valid {
                ui.colored_label(EMBER, "Over 180 s. Choose Fit or increase the speed.");
            } else if !self.result.is_empty() {
                ui.label(short(&self.result, 90));
            }
        });
        if self.job.is_none() && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            open = false;
        }
        open
    }
}
