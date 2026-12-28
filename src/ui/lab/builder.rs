//! Rule creation uses the same conditions, persistence and matcher as an existing rule.
use super::*;
use egui::{Button, RichText, TextEdit};

/// The small example list is independent of the full preview and hunt.
pub(super) struct Sample {
    host: Option<usize>,
    scanned: usize,
    pairs: Vec<(String, String, usize)>,
}

impl Sample {
    fn read(t: &Timeline, host: Option<usize>) -> Self {
        let mut pairs = std::collections::BTreeMap::new();
        let mut scanned = 0;
        for r in t.rows.iter().take(16384).filter(|r| host.is_none_or(|h| h == r.host_ix as usize) && crate::hunt::tree::is_process_start(&r.artifact)).take(4096) {
            scanned += 1;
            let parent = crate::hunt::tree::file_name(&r.parent);
            let name = r.name();
            // The editor treats commas as alternatives. Never silently widen a rule.
            if [name, parent].iter().any(|s| s.is_empty() || s.contains([',', '\r', '\n'])) {
                continue;
            }
            *pairs.entry((parent, name)).or_insert(0usize) += 1;
        }
        let mut pairs: Vec<_> = pairs.into_iter().collect();
        pairs.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        Self { host, scanned, pairs: pairs.into_iter().take(5).map(|((p, c), n)| (p.to_string(), c.to_string(), n)).collect() }
    }
}

pub(super) enum Template {
    Blank,
    Pair(String, String),
    Expected(String, Vec<String>),
    Process,
    Command,
    Copy(usize),
    Lineage(Rule),
}

fn unique_id(rules: &[Rule], base: &str) -> String {
    let mut name = base.to_owned();
    let mut suffix = 2;
    while rules.iter().any(|r| r.id.eq_ignore_ascii_case(&name)) {
        name = format!("{base}-{suffix}");
        suffix += 1;
    }
    name
}

pub(super) fn create(lab: &mut Lab, template: Template, time: f64) {
    let blank = matches!(template, Template::Blank);
    let mut rule = Rule::blank(lab.rules.len() + 1);
    let mut index = lab.rules.len();
    match template {
        Template::Blank => rule.title.clear(),
        Template::Process => {
            rule.id = "PROCESS-NAME".into();
            rule.title = "Watch a process".into();
            rule.conds[0].text = "powershell.exe, pwsh.exe".into();
        }
        Template::Pair(parent, child) => {
            rule.id = "PARENT-CHILD".into();
            rule.title = format!("{parent} starts {child}");
            rule.conds = vec![Cond::new(Field::Creator, Op::Is, &parent), Cond::new(Field::Process, Op::Is, &child)];
        }
        Template::Expected(child, parents) => {
            let name = child.strip_suffix(".exe").unwrap_or(&child);
            rule.id = format!("{}-PARENT", name.to_ascii_uppercase().replace(' ', "-"));
            rule.title = format!("Unexpected parent of {child}");
            rule.why = "Review the creator path, account and time. Check local exceptions before drawing conclusions.".into();
            rule.conds = vec![Cond::new(Field::Family, Op::Is, &format!("{child} < {}", parents.join(", ")))];
        }
        Template::Command => {
            rule.id = "COMMAND-TEXT".into();
            rule.title = "Look for a command-line fragment".into();
            rule.conds = vec![Cond::new(Field::Command, Op::Contains, ".ps1")];
        }
        Template::Lineage(new) => rule = new,
        Template::Copy(i) => {
            rule = lab.rules[i].clone();
            rule.id.push_str("-COPY");
            index = i + 1;
        }
    }
    rule.id = unique_id(&lab.rules, &rule.id);
    lab.templates = false;
    lab.rules.insert(index, rule);
    lab.open_rule(index);
    if blank {
        lab.focus_condition = Some((index, 0));
    }
    lab.touched(time);
}

/// Each starter is a working rule. The small diagrams also serve as its icon.
fn tile(ui: &mut egui::Ui, width: f32, kind: usize, title: &str, example: &str, color: Color32, time: f64) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(width, 120.0), Sense::click());
    let p = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
    let over = resp.hovered();
    let fill = theme::mix(theme::PANEL, color, if over { 0.14 } else { 0.035 });
    p.rect_filled(rect, 11.0, fill);
    p.rect_stroke(rect, 11.0, Stroke::new(1.0, tint(color, if over { 0.85 } else { 0.32 })), egui::StrokeKind::Inside);
    let c = rect.min + vec2(34.0, 31.0);
    fx::glow_disc(&p, c, 32.0, tint(color, 0.3));
    let ink = Stroke::new(1.6, color);
    match kind {
        0 => {
            p.rect_stroke(Rect::from_center_size(c, vec2(31.0, 24.0)), 4.0, ink, egui::StrokeKind::Middle);
            p.line_segment([c + vec2(-15.0, -5.0), c + vec2(15.0, -5.0)], ink);
            fx::diamond(&p, c + vec2(0.0, 3.0), 4.0, color);
        }
        1 => {
            for y in [-10.0, 10.0] {
                let b = c + vec2(14.0, y);
                p.line_segment([c - vec2(14.0, 0.0), c], ink);
                p.line_segment([c, c + vec2(0.0, y)], ink);
                p.line_segment([c + vec2(0.0, y), b], ink);
                p.circle_filled(b, 4.0, color);
            }
            p.circle_filled(c - vec2(14.0, 0.0), 4.0, color);
        }
        _ => {
            p.line_segment([c + vec2(-12.0, -9.0), c - vec2(2.0, 0.0)], ink);
            p.line_segment([c - vec2(2.0, 0.0), c + vec2(-12.0, 9.0)], ink);
            p.line_segment([c + vec2(1.0, 9.0), c + vec2(13.0, 9.0)], ink);
        }
    }
    let right = rect.right() - 20.0;
    for k in 0..15 {
        let z = fx::pulse(time + k as f64 * 0.13, 2.8);
        let x = right - k as f32 * 4.0;
        let h = 2.0 + z * fx::hash(k + 40) * 13.0;
        p.line_segment([pos2(x, c.y - h), pos2(x, c.y + h)], Stroke::new(1.5, tint(color, 0.23 + z * 0.45)));
    }
    p.text(rect.min + vec2(16.0, 68.0), Align2::LEFT_CENTER, title, theme::strong(16.0), theme::WOOL);
    p.text(rect.min + vec2(16.0, 94.0), Align2::LEFT_CENTER, short(example, ((width - 29.0) / 7.0) as usize), theme::mono(11.5), color);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text("Create an editable rule with these values")
}

pub(super) fn start(app: &mut App, ui: &mut egui::Ui) {
    let lab = &mut app.lab;
    let time = if app.motion { app.time } else { 0.0 };
    ui.add_space(5.0);
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("Build a rule").font(theme::strong(21.0)).color(theme::WOOL));
        if action(ui, "Review rules →", theme::TRAIL).clicked() {
            lab.chosen = Chosen::Library(0);
        }
        if action(ui, "Process rules →", theme::TRAIL).clicked() {
            lab.chosen = Chosen::Lineage;
        }
        if action(ui, "Explore startup paths →", theme::SNOW).clicked() {
            lab.chosen = Chosen::Guide;
        }
    });
    ui.label(RichText::new("Choose a starting point or pick a rule from the library. Preview matches as you edit.").color(theme::DIM));
    ui.add_space(7.0);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 12.0;
        let width = if ui.available_width() < 555.0 { ui.available_width() } else { ((ui.available_width() - 26.0) / 3.0).floor() };
        if tile(ui, width, 0, "Process name", "powershell.exe, pwsh.exe", theme::SNOW, time).clicked() {
            create(lab, Template::Process, app.time);
        }
        let pair = tile(ui, width, 1, "Parent → child", "spoolsv.exe → cmd.exe", theme::TRAIL, time);
        #[cfg(test)]
        {
            lab.pair_at = Some(pair.rect.center());
        }
        if pair.clicked() {
            create(lab, Template::Pair("spoolsv.exe".into(), "cmd.exe".into()), app.time);
        }
        if tile(ui, width, 2, "Command line", "contains .ps1", theme::EMBER, time).clicked() {
            create(lab, Template::Command, app.time);
        }
    });
    ui.add_space(15.0);
    if lab.sample.as_ref().is_none_or(|s| s.host != app.host) {
        lab.sample = Some(Sample::read(&app.t, app.host));
    }
    let sample = lab.sample.as_ref().unwrap();
    let mut picked = None;
    if !sample.pairs.is_empty() {
        ui.horizontal_wrapped(|ui| {
            ui.label(caption("START FROM AN OBSERVED PAIR"));
            ui.colored_label(theme::FAINT, format!("Sample of {} process starts", thousands(sample.scanned as u64)));
        });
        ui.add_space(3.0);
        let full = ui.available_width();
        let most = sample.pairs[0].2;
        for (parent, child, count) in &sample.pairs {
            let (r, resp) = ui.allocate_exact_size(vec2(full, 35.0), Sense::click());
            let p = ui.painter().with_clip_rect(r.intersect(ui.clip_rect()));
            p.rect_filled(r, 6.0, if resp.hovered() { theme::CARD } else { theme::PANEL });
            let mid = r.center().y;
            let w = (full * 0.25).min(255.0);
            let n = ((w - 32.0) / 7.5) as usize;
            p.text(pos2(r.left() + 14.0, mid), Align2::LEFT_CENTER, short(parent, n), theme::mono(12.5), theme::DIM);
            p.text(pos2(r.left() + w, mid), Align2::CENTER_CENTER, "→", theme::sans(16.0), theme::TRAIL);
            p.text(pos2(r.left() + w + 20.0, mid), Align2::LEFT_CENTER, short(child, n), theme::mono(12.5), theme::WOOL);
            if full > 480.0 {
                let a = pos2(r.left() + 2.0 * w + 16.0, mid);
                let b = pos2(r.right() - 170.0, mid);
                p.line_segment([a, b], Stroke::new(3.0, theme::LINE));
                p.line_segment([a, a.lerp(b, *count as f32 / most as f32)], Stroke::new(3.0, theme::TRAIL));
            }
            p.text(pos2(r.right() - 112.0, mid), Align2::RIGHT_CENTER, count.to_string(), theme::mono(12.5), theme::DIM);
            p.text(pos2(r.right() - 14.0, mid), Align2::RIGHT_CENTER, "+ Use pair", theme::strong(12.0), theme::TRAIL);
            if resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(format!("{parent} → {child}")).clicked() {
                picked = Some(Template::Pair(parent.clone(), child.clone()));
            }
        }
    }
    if let Some(t) = picked {
        create(lab, t, app.time);
    }
    ui.add_space(9.0);
    ui.horizontal_wrapped(|ui| {
        if let Some(file) = &lab.file {
            ui.colored_label(theme::DIM, "Rules are saved locally.").on_hover_text(file.display().to_string());
        } else {
            ui.colored_label(theme::DIM, "Rules in this window only");
        }
        if lab.confirm_restore {
            if ui.button("Replace edits to built-in templates").clicked() {
                for starter in rules::starters() {
                    match lab.rules.iter_mut().find(|r| r.id == starter.id) {
                        Some(r) => *r = starter,
                        None => lab.rules.push(starter),
                    }
                }
                lab.touched(app.time);
                lab.confirm_restore = false;
            }
            if ui.button("Cancel").clicked() {
                lab.confirm_restore = false;
            }
        } else if ui.button("Restore starter rules").clicked() {
            lab.confirm_restore = true;
        }
    });
}

/// A preview is scoped to the rule and host that requested it. Dropping the
/// receiver on a subsequent edit prevents a late answer replacing a newer one.
pub(super) struct Preview {
    rule: Rule,
    host: Option<usize>,
    fire: u32,
    state: Trial,
}

enum Trial {
    Waiting(f64),
    Working(Receiver<Vec<usize>>),
    Help(String),
    Matches(Vec<usize>, bool),
}

impl Preview {
    fn new(lab: &Lab, index: usize, t: &Timeline, host: Option<usize>, time: f64) -> Self {
        let rule = lab.rules[index].clone();
        let same = lab.fired.as_ref().filter(|f| f.host.as_deref() == host.and_then(|h| t.hosts.get(h)).map(|h| h.name.as_str()));
        let state = if let Some(problem) = rules::problem(&rule) {
            Trial::Help(problem)
        } else if rule.conds.iter().all(|c| c.values().is_empty()) {
            Trial::Help("Enter a value to preview matching events.".into())
        } else if let Some((f, index)) = same.and_then(|f| f.rules.iter().position(|r| r == &rule && r.on).map(|j| (f, j))) {
            Trial::Matches(f.hits.iter().filter(|h| h.rule == index).map(|h| h.row).collect(), true)
        } else if t.rows.len() > LIVE_ROWS {
            Trial::Help("Large timeline. Enable this rule and run the hunt to check all events.".into())
        } else {
            Trial::Waiting(time + 0.14)
        };
        Self { rule, host, fire: lab.fires, state }
    }

    fn poll(&mut self, t: &Arc<Timeline>, time: f64, ctx: &egui::Context) {
        match &self.state {
            Trial::Waiting(at) if time < *at => ctx.request_repaint_after(std::time::Duration::from_secs_f64(*at - time)),
            Trial::Waiting(_) => {
                let mut rule = self.rule.clone();
                rule.on = true;
                let (t, host, ctx) = (Arc::clone(t), self.host, ctx.clone());
                let (tx, rx) = channel();
                self.state = Trial::Working(rx);
                rayon::spawn(move || {
                    let hits = rules::fire(&[rule], &t, host);
                    let _ = tx.send(hits.into_iter().map(|h| h.row).collect());
                    ctx.request_repaint();
                });
            }
            Trial::Working(rx) => match rx.try_recv() {
                Ok(rows) => self.state = Trial::Matches(rows, false),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => self.state = Trial::Help("Preview unavailable. Run the hunt to retry.".into()),
                Err(_) => {}
            },
            _ => {}
        }
    }

    pub(super) fn answer(&self) -> Result<(&[usize], bool), &str> {
        match &self.state {
            Trial::Matches(rows, from_hunt) => Ok((rows, *from_hunt)),
            Trial::Help(msg) => Err(msg),
            _ => Err("Checking this rule…"),
        }
    }
}

fn action(ui: &mut egui::Ui, label: &str, color: Color32) -> egui::Response {
    ui.add(Button::new(RichText::new(label).font(theme::strong(12.0)).color(color)).fill(tint(color, 0.07)).stroke(Stroke::new(1.0, tint(color, 0.35))).corner_radius(6).min_size(vec2(0.0, 26.0)))
}

fn hint(field: Field, op: Op) -> &'static str {
    if op == Op::Matches {
        return "Regular expression";
    }
    match field {
        Field::Process => "cmd.exe, powershell.exe",
        Field::Creator | Field::Ancestor => "WINWORD.EXE, EXCEL.EXE",
        Field::Artifact => "evtx:4688",
        Field::Command => "Text to find in the command line",
        Field::Path => r"C:\Windows\System32",
        Field::User => "Account name",
        Field::Host => "Computer name",
        Field::Family => "One relationship per line",
    }
}

fn condition(ui: &mut egui::Ui, c: &mut Cond, k: usize, focus: bool) -> bool {
    let mut remove = false;
    let value = |ui: &mut egui::Ui, c: &mut Cond, width: f32| {
        let edit = ui.add(TextEdit::singleline(&mut c.text).font(theme::mono(13.0)).hint_text(hint(c.field, c.op)).desired_width(width));
        if focus {
            edit.request_focus();
            edit.scroll_to_me(None);
        }
        if !c.text.is_empty() {
            edit.on_hover_text(&c.text);
        }
    };
    ui.push_id(k, |ui| {
        let color = match c.field {
            Field::Creator | Field::Ancestor | Field::Family => theme::DUSK,
            Field::Process | Field::Path => theme::TRAIL,
            _ => theme::SNOW,
        };
        egui::Frame::new().fill(theme::PANEL).corner_radius(8).inner_margin(egui::Margin::symmetric(10, 7)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let stacked = ui.available_width() < 500.0;
            ui.horizontal(|ui| {
                ui.set_height(27.0);
                ui.spacing_mut().item_spacing.x = 7.0;
                let (rect, _) = ui.allocate_exact_size(vec2(50.0, 23.0), Sense::hover());
                ui.painter().rect_filled(rect, 5.0, tint(color, 0.12));
                ui.painter().text(rect.center(), Align2::CENTER_CENTER, if k == 0 { "WHEN" } else { "AND" }, theme::strong(11.0), color);
                egui::ComboBox::from_id_salt("field")
                    .selected_text(RichText::new(c.field.word()).color(color))
                    .width(106.0)
                    .show_ui(ui, |ui| {
                        for f in Field::ALL {
                            ui.selectable_value(&mut c.field, f, f.word()).on_hover_text(f.meaning());
                        }
                    })
                    .response
                    .on_hover_text(c.field.meaning());
                if c.field != Field::Family {
                    egui::ComboBox::from_id_salt("op").selected_text(c.op.word()).width(132.0).show_ui(ui, |ui| {
                        for o in Op::ALL {
                            ui.selectable_value(&mut c.op, o, o.word());
                        }
                    });
                    if !stacked {
                        value(ui, c, ui.available_width() - 44.0);
                    }
                } else {
                    let t = rules::Table::of(&c.text);
                    let n = t.expected.len() + t.allowed.len() + t.never.len();
                    ui.colored_label(theme::DIM, format!("{} {}", n, if n == 1 { "relationship" } else { "relationships" }));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    remove = ui.add(Button::new(RichText::new("×").font(theme::strong(16.0)).color(theme::DIM)).frame(false)).on_hover_text("Remove this condition").clicked();
                });
            });
            if c.field == Field::Family && lineage::split(&c.text).is_some() {
                lineage::edit(ui, &mut c.text);
            } else if c.field == Field::Family {
                egui::ScrollArea::vertical().id_salt("facts").max_height(172.0).show(ui, |ui| {
                    ui.add(TextEdit::multiline(&mut c.text).font(theme::mono(12.0)).desired_width(f32::INFINITY).desired_rows(6).hint_text("svchost.exe < services.exe\nwinword.exe ! cmd.exe"));
                });
            } else if stacked {
                value(ui, c, f32::INFINITY);
            }
        });
    });
    remove
}

pub(super) fn editor(app: &mut App, ui: &mut egui::Ui, index: usize) {
    let lab = &mut app.lab;
    let before = lab.rules[index].clone();
    let mut copy = false;
    let mut remove = false;
    let (others, rest) = lab.rules.split_at_mut(index);
    let (rule, following) = rest.split_first_mut().unwrap();
    let mut name = lab.edit_id.take().filter(|(i, _)| *i == index).map_or_else(|| rule.id.clone(), |(_, s)| s);
    let mut bad_id = false;
    ui.push_id(("rule", index), |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(caption("RULE BUILDER"));
            if ui.selectable_label(rule.on, if rule.on { "Enabled" } else { "Disabled" }).clicked() {
                rule.on = !rule.on;
            }
            if lab.file.is_none() {
                ui.colored_label(theme::FAINT, "Window only");
            } else if lab.trouble.is_none() {
                ui.colored_label(theme::FAINT, if lab.unsaved.is_some() { "Saving…" } else { "Saved locally" });
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if lab.confirm_delete == Some(index) {
                    if action(ui, "Cancel", theme::DIM).clicked() {
                        lab.confirm_delete = None;
                    }
                    remove = action(ui, "Confirm delete", theme::HEATHER).clicked();
                } else {
                    if action(ui, "Delete", theme::HEATHER).clicked() {
                        lab.confirm_delete = Some(index);
                    }
                    copy = action(ui, "Duplicate", theme::DIM).clicked();
                }
            });
        });
        ui.add_space(3.0);
        ui.horizontal_wrapped(|ui| {
            let id =
                ui.add(TextEdit::singleline(&mut name).font(theme::mono(13.0)).hint_text("RULE-ID").desired_width((ui.available_width() * 0.32).clamp(115.0, 240.0))).on_hover_text("Unique rule ID");
            bad_id = name.trim().is_empty() || others.iter().chain(following.iter()).any(|r| r.id.eq_ignore_ascii_case(name.trim()));
            if id.has_focus() {
                lab.edit_id = Some((index, name.clone()));
            }
            if !bad_id {
                rule.id = name.trim().to_owned();
            }
            ui.add(TextEdit::singleline(&mut rule.mitre).desired_width(100.0).font(theme::mono(12.5)).hint_text("ATT&CK ID")).on_hover_text("Optional technique");
            ui.label(caption("SEVERITY"));
            for level in Level::ALL {
                let on = rule.level == level;
                let c = level_color(level);
                if ui
                    .add(
                        Button::new(RichText::new(level.word()).color(if on { theme::INK_DEEP } else { c }).font(theme::strong(12.0)))
                            .stroke(Stroke::new(1.0, tint(c, 0.5)))
                            .fill(if on { c } else { theme::INK_DEEP })
                            .corner_radius(14)
                            .min_size(vec2(50.0, 25.0)),
                    )
                    .clicked()
                {
                    rule.level = level;
                }
            }
        });
        if bad_id {
            ui.colored_label(theme::BROOM, format!("Choose a unique, nonempty ID. Keeping {} until then.", rule.id));
        }
        ui.add(TextEdit::singleline(&mut rule.title).font(theme::strong(16.0)).desired_width(f32::INFINITY).hint_text("Describe what this rule detects"));
        ui.add_space(5.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(caption("MATCH ALL CONDITIONS"));
            ui.colored_label(theme::DIM, "Commas separate alternatives. For regex, use one pattern.");
        });
        let mut gone = None;
        let focus = lab.focus_condition.take();
        for (k, c) in rule.conds.iter_mut().enumerate() {
            if condition(ui, c, k, focus == Some((index, k))) {
                gone = Some(k);
            }
        }
        if let Some(k) = gone {
            rule.conds.remove(k);
        }
        ui.horizontal_wrapped(|ui| {
            for (name, field, op) in [("+ Condition", Field::Command, Op::Contains), ("+ Parent", Field::Creator, Op::Is), ("+ Process", Field::Process, Op::Is), ("+ User", Field::User, Op::Is)] {
                let button = action(ui, name, if name == "+ Condition" { theme::TRAIL } else { theme::DIM });
                #[cfg(test)]
                if field == Field::User {
                    lab.add_user_at = Some(button.rect.center());
                }
                if button.clicked() {
                    lab.focus_condition = Some((index, rule.conds.len()));
                    rule.conds.push(Cond::new(field, op, ""));
                }
            }
        });
        if rule.conds.iter().any(|c| c.values().is_empty()) {
            ui.colored_label(theme::BROOM, "Empty conditions are skipped. Add a value or remove the condition.");
        }
        let color = level_color(rule.level);
        let platform = [guide::Platform::Windows, guide::Platform::Linux].into_iter().find(|p| rule.conds.get(1) == Some(&p.scope()));
        let single = (rule.conds.len() == 1 || (rule.conds.len() == 2 && platform.is_some()))
            && rule.conds[0].field == Field::Family
            && lineage::split(&rule.conds[0].text).is_some();
        if rule.table() && !single {
            signs(ui, color);
        } else if single {
            let (kind, parents, children) = lineage::split(&rule.conds[0].text).unwrap();
            ui.add_space(5.);
            ui.label(RichText::new(kind.sentence(parents, children)).color(theme::WOOL));
            ui.colored_label(theme::DIM, "Process starts only. Missing parents and same-name pairs are skipped.");
            if action(ui, "Check startup guide →", theme::SNOW).clicked() {
                if let Some(p) = platform {
                    lab.platform = p;
                }
                lab.chosen = Chosen::Guide;
            }
        } else if rule.kin() {
            family(ui, rule, color, if app.motion { app.time } else { 0.0 });
        }
        ui.add_space(3.0);
        if !single {
            ui.add(egui::Label::new(RichText::new(rule.sentence()).color(theme::WOOL).font(theme::sans(13.5))).wrap());
        }
        egui::CollapsingHeader::new("Investigation notes & possible false positives").show(ui, |ui| {
            ui.add(TextEdit::multiline(&mut rule.why).desired_rows(2).desired_width(f32::INFINITY).hint_text("How to interpret this match"));
        });
    });
    if *rule != before {
        lab.touched(app.time);
    }
    if remove {
        lab.rules.remove(index);
        lab.chosen = Chosen::All;
        lab.touched(app.time);
        lab.trial = None;
        return;
    }
    if copy {
        create(lab, Template::Copy(index), app.time);
    }
    let Chosen::Mine(index) = lab.chosen else {
        return;
    };
    if lab.trial.as_ref().is_none_or(|p| p.rule != lab.rules[index] || p.host != app.host || p.fire != lab.fires) {
        lab.trial = Some(Preview::new(lab, index, &app.t, app.host, app.time));
    }
    lab.trial.as_mut().unwrap().poll(&app.t, app.time, ui.ctx());
}

/// A paged inventory of the current rule set before a global hunt.
pub(super) fn library(app: &mut App, ui: &mut egui::Ui, page: usize) {
    let lab = &mut app.lab;
    let cols = if ui.available_width() >= 700. { 2 } else { 1 };
    let per_page = 5 * cols;
    let count = lab.rules.len();
    let pages = count.div_ceil(per_page).max(1);
    let page = page.min(pages - 1);
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("Rule library").font(theme::strong(21.)).color(theme::WOOL));
        ui.add_space(12.);
        ui.label(format!("{} enabled out of {count}", lab.rules.iter().filter(|r| r.on).count()));
        ui.add_space(12.);
        if ui.add_enabled(page > 0, Button::new("← Previous")).clicked() {
            lab.chosen = Chosen::Library(page.saturating_sub(1));
        }
        ui.label(format!("{} / {pages}", page + 1));
        if ui.add_enabled(page + 1 < pages, Button::new("Next →")).clicked() {
            lab.chosen = Chosen::Library(page + 1);
        }
    });
    ui.add_space(6.);
    ui.colored_label(theme::DIM, "Switch rules on or off here. Select a card to inspect its conditions. Run hunt checks all enabled rules.");
    ui.add_space(8.);
    let w = (ui.available_width() - 12. * (cols - 1) as f32) / cols as f32;
    let start = page * per_page;
    for offset in (start..(start + per_page).min(count)).step_by(cols) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 12.;
            for ix in offset..(offset + cols).min(count) {
                let rule = &lab.rules[ix];
                let (r, _) = ui.allocate_exact_size(vec2(w, 60.), Sense::hover());
                let switch = Rect::from_center_size(pos2(r.right() - 28., r.top() + 18.), vec2(30., 16.));
                let resp = ui.interact(Rect::from_min_max(r.min, r.max - vec2(54., 0.)), ui.scope_id().with(("rule_card", ix)), Sense::click());
                let p = ui.painter().with_clip_rect(ui.clip_rect().intersect(r));
                let c = if rule.on { level_color(rule.level) } else { theme::FAINT };
                p.rect_filled(r, 7., if resp.hovered() { theme::CARD } else { theme::PANEL });
                p.rect_filled(Rect::from_min_size(r.min + vec2(0., 8.), vec2(3., 44.)), 2., c);
                let label = if rule.on { rule.level.word() } else { "off" };
                let left = r.left() + 14.;
                p.text(pos2(r.right() - 55., r.top() + 18.), Align2::RIGHT_CENTER, label, theme::strong(13.), c);
                p.text(pos2(left, r.top() + 18.), Align2::LEFT_CENTER, short(&rule.id, ((w - 138.) / 8.5) as usize), theme::mono(13.), c);
                p.text(pos2(left, r.top() + 40.), Align2::LEFT_CENTER, short(&rule.title, ((w - 30.) / 7.8) as usize), theme::sans(14.), theme::WOOL);
                if super::toggle(ui, switch, ui.scope_id().with(("library_switch", ix)), rule.on, c) {
                    lab.rules[ix].on = !rule.on;
                    lab.touched(app.time);
                } else if resp.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(&rule.title).clicked() {
                    lab.open_rule(ix);
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn event(host_ix: u32, parent: &str, process: &str) -> data::Row {
        data::Row { host_ix, parent: parent.into(), process: process.into(), artifact: "evtx:4688".into(), ..Default::default() }
    }

    #[test]
    fn templates_and_copies_have_distinct_ids_and_independent_conditions() {
        let mut lab = Lab::default();
        create(&mut lab, Template::Process, 0.0);
        lab.rules[0].id.make_ascii_lowercase();
        create(&mut lab, Template::Process, 1.0);
        assert_eq!(lab.rules[1].id, "PROCESS-NAME-2");
        create(&mut lab, Template::Copy(0), 2.0);
        create(&mut lab, Template::Copy(0), 3.0);
        assert_eq!(lab.chosen, Chosen::Mine(1));
        assert_eq!(lab.rules[1].id, "process-name-COPY-2");
        lab.rules[1].conds[0].text.clear();
        assert_ne!(lab.rules[0].conds, lab.rules[1].conds);
        assert_eq!(lab.rules[0].conds, lab.rules[2].conds);
        assert!(lab.waiting() && lab.changed);
    }

    #[test]
    fn observed_pairs_respect_the_host_and_skip_ambiguous_alternatives() {
        let mut t = Timeline::default();
        t.rows = vec![
            event(0, "other.exe", "cmd.exe"),
            event(1, r"C:\bin\a.exe", r"C:\Windows\b.exe"),
            event(1, "a.exe", "b.exe"),
            event(1, "a.exe", "b,c.exe"),
            event(1, "", "orphan.exe"),
            event(1, "a,b.exe", "c.exe"),
            data::Row { artifact: "ntfs:mft:created".into(), ..event(1, "unrelated", "example.exe") },
        ];
        let sample = Sample::read(&t, Some(1));
        assert_eq!(sample.scanned, 5);
        assert_eq!(sample.pairs, [("a.exe".to_owned(), "b.exe".to_owned(), 2)]);
        let mut lab = Lab::default();
        create(&mut lab, Template::Pair("a.exe".into(), "b.exe".into()), 0.0);
        assert_eq!(rules::fire(&lab.rules, &t, Some(1)), [Hit { row: 1, rule: 0 }, Hit { row: 2, rule: 0 }]);
    }

    #[test]
    fn the_live_preview_debounces_and_checks_even_a_disabled_draft_without_enabling_it() {
        let mut lab = Lab::default();
        create(&mut lab, Template::Pair("word.exe".into(), "cmd.exe".into()), 0.0);
        lab.rules[0].on = false;
        let mut t = Timeline::default();
        t.rows = vec![event(0, "word.exe", "cmd.exe"), event(1, "WORD.exe", "CMD.exe"), event(1, "word.exe", "other.exe")];
        let t = Arc::new(t);
        let mut preview = Preview::new(&lab, 0, &t, Some(1), 5.0);
        let ctx = egui::Context::default();
        preview.poll(&t, 5.1, &ctx);
        assert!(matches!(preview.state, Trial::Waiting(_)));
        let start = Instant::now();
        while preview.answer().is_err() {
            preview.poll(&t, 5.2, &ctx);
            assert!(start.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(preview.answer(), Ok((&[1usize][..], false)));
        assert!(!lab.can_fire());
        assert!(lab.fired.is_none() && rules::fire(&lab.rules, &t, None).is_empty());
    }

    #[test]
    fn a_preview_reuses_only_an_identical_rule_and_scope() {
        let mut lab = Lab::default();
        create(&mut lab, Template::Command, 0.0);
        let mut t = Timeline::default();
        t.hosts.push(data::Host { name: "WS".into(), ..Default::default() });
        lab.fired = Some(Fired { rules: lab.rules.clone(), hits: vec![Hit { row: 4, rule: 0 }], host: Some("WS".into()), ..Default::default() });
        lab.changed = false;
        assert!(lab.stale(None));
        assert!(!lab.stale(Some("WS")));
        assert_eq!(Preview::new(&lab, 0, &t, Some(0), 0.0).answer(), Ok((&[4usize][..], true)));
        assert!(matches!(Preview::new(&lab, 0, &t, None, 0.0).state, Trial::Waiting(_)));
        lab.rules[0].conds[0].text = "other".into();
        assert!(matches!(Preview::new(&lab, 0, &t, Some(0), 0.0).state, Trial::Waiting(_)));
        lab.trial = Some(Preview::new(&lab, 0, &t, None, 0.0));
        lab.sample = Some(Sample::read(&t, None));
        lab.forget();
        assert!(lab.trial.is_none() && lab.sample.is_none() && lab.fired.is_none());
    }

    #[test]
    fn empty_conditions_and_invalid_patterns_show_help_instead_of_stale_rows() {
        let mut lab = Lab::default();
        create(&mut lab, Template::Blank, 0.0);
        let check = |lab: &Lab| assert!(matches!(Preview::new(lab, 0, &Timeline::default(), None, 0.0).state, Trial::Help(_)));
        check(&lab);
        lab.rules[0].conds[0] = Cond::new(Field::Command, Op::Matches, "[");
        check(&lab);
        lab.rules[0].conds[0] = Cond::new(Field::Family, Op::Is, "no relationship");
        check(&lab);
    }
}
