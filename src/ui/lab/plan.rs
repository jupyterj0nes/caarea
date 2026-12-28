//! Confirm an interactive hunt. Edits stay local until the examiner starts the run.
use super::statistics::Scope;
use super::*;
use egui::{RichText, Ui};
pub struct Draft {
    pub from: String,
    pub to: String,
    host: Option<usize>,
    enabled: Vec<bool>,
    problems: Vec<Option<String>>,
    pub processes: bool,
    pub pairs: bool,
    find: String,
}

impl Draft {
    pub fn new(app: &App) -> Self {
        let options = app.lab.scope;
        let format = |at: Option<f64>| {
            at.and_then(|ts| chrono::DateTime::from_timestamp_micros((ts * 1e6).round() as i64))
                .map(|x| x.format("%Y-%m-%d %H:%M:%S%.f").to_string())
                .unwrap_or_default()
        };
        Self {
            from: format(options.from),
            to: format(options.to),
            host: app.host,
            enabled: app.lab.rules.iter().map(|r| r.on).collect(),
            problems: app
                .lab
                .rules
                .iter()
                .map(|r| rules::problem(r).or_else(|| r.conds.iter().all(|c| c.values().is_empty()).then(|| "Missing condition".into())))
                .collect(),
            processes: options.processes,
            pairs: options.pairs,
            find: String::new(),
        }
    }
    fn validate(&self) -> Result<Scope, String> {
        let bound = |s: &str, end: bool| {
            if s.trim().is_empty() {
                Ok(None)
            } else {
                crate::utils::parse_toi_bound(s, end)
                    .map(|s| data::secs_of(&s))
                    .filter(|n| n.is_finite())
                    .map(Some)
                    .ok_or_else(|| "Enter a UTC date or date and time, for example 2026-01-30 14:15:00.".to_string())
            }
        };
        let from = bound(&self.from, false)?;
        let to = bound(&self.to, true)?;
        if matches!((from,to),(Some(a),Some(b)) if a>b) {
            return Err("The end precedes the cutoff.".into());
        }
        if (self.processes || self.pairs) && from.is_none() {
            return Err("Set a cutoff to separate the baseline from the hunt.".into());
        }
        if !self.processes && !self.pairs && !self.enabled.iter().any(|b| *b) {
            return Err("Select a rule or statistical test.".into());
        }
        if self.enabled.iter().zip(&self.problems).any(|(on, p)| *on && p.is_some()) {
            return Err("Disable or fix rules marked invalid before running.".into());
        }
        Ok(Scope { from, to, processes: self.processes, pairs: self.pairs })
    }
    fn rules(&mut self, ui: &mut Ui, rules: &[Rule], height: f32) {
        let n = self.enabled.iter().filter(|v| **v).count();
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(format!("RULES    {n} / {}", rules.len())).font(theme::strong(13.)).color(theme::TRAIL));
            if ui.small_button("All").clicked() {
                self.enabled.fill(true);
            }
            if ui.small_button("None").clicked() {
                self.enabled.fill(false);
            }
            ui.add(egui::TextEdit::singleline(&mut self.find).hint_text("Filter rules").desired_width(135.));
        });
        let needle = self.find.trim().to_ascii_lowercase();
        egui::ScrollArea::vertical().id_salt("hunt_confirm_rules").max_height(height).auto_shrink([false, false]).show(ui, |ui| {
            for (i, r) in rules.iter().enumerate() {
                if !needle.is_empty() && !format!("{} {} {}", r.id, r.title, r.mitre).to_ascii_lowercase().contains(&needle) {
                    continue;
                }
                ui.push_id(i, |ui| {
                    let problem = self.problems[i].as_deref();
                    ui.horizontal(|ui| {
                        let label = if problem.is_some() { format!("INVALID  {}", r.id) } else { short(&r.id, 32) };
                        ui.checkbox(&mut self.enabled[i], RichText::new(label).font(theme::mono(12.)).color(level_color(r.level)))
                            .on_hover_text(problem.map(str::to_string).unwrap_or_else(|| format!("{}  {}\n{}", r.title, r.mitre, r.sentence())));
                        if ui.available_width() > 100. {
                            let available = ui.available_width();
                            let (rct, _) = ui.allocate_exact_size(vec2(available, 18.), Sense::hover());
                            super::super::timeline::cell_text(ui.painter(), rct.left_center(), available, &r.title, theme::DIM);
                        }
                    });
                });
            }
        });
    }
    fn statistics(&mut self, ui: &mut Ui) {
        ui.label(RichText::new("STATISTICAL HUNTING").font(theme::strong(13.)).color(theme::SNOW));
        ui.add_space(6.);
        ui.checkbox(&mut self.processes, "Process frequency");
        ui.checkbox(&mut self.pairs, "Parent → child frequency");
        ui.add_space(6.);
        ui.colored_label(theme::DIM, "Compare process starts before and after the cutoff on the same host and source.");
        ui.add_space(6.);
        ui.colored_label(theme::SNOW, "Fisher exact test  ·  FDR 5%");
        ui.label("New patterns and statistical changes are reported separately from rule alerts.");
    }
}

pub(crate) fn show(app: &mut App, ctx: &egui::Context, actions: &mut Vec<Action>) {
    let Some(mut draft) = app.lab.prepare.take() else { return };
    if draft.enabled.len() != app.lab.rules.len() || draft.host.is_some_and(|h| h >= app.t.hosts.len()) {
        return;
    }
    let mut run = false;
    let mut cancel = false;
    let size = ctx.content_rect().size();
    let w = (size.x - 78.).clamp(265., 985.);
    let height = (size.y - 360.).clamp(164., 269.);
    let reply = egui::Modal::new(egui::Id::unique("hunt_configuration")).show(ctx, |ui| {
        ui.set_width(w);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Configure hunt").font(theme::strong(23.)).color(theme::WOOL));
            ui.add_space(15.);
            egui::ComboBox::from_id_salt("hunt_scope_host")
                .width(187.)
                .selected_text(draft.host.map_or_else(|| format!("All {} hosts", app.t.hosts.len()), |i| short(&app.t.hosts[i].name, 22)))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut draft.host, None, "All hosts");
                    for (i, host) in app.t.hosts.iter().enumerate() {
                        ui.selectable_value(&mut draft.host, Some(i), &host.name);
                    }
                });
            let total = draft.host.map_or(app.t.rows.len(), |i| app.t.hosts[i].rows);
            ui.colored_label(theme::DIM, format!("{} events before date limits", thousands(total as u64)));
        });
        ui.separator();
        egui::ScrollArea::vertical().id_salt("hunt_config_body").max_height((size.y - 195.).max(105.)).auto_shrink([false, true]).show(ui, |ui| {
            ui.set_width(w - 16.);
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(theme::EMBER, "Case start / cutoff (UTC)")
                    .on_hover_text("Earlier events remain available for the baseline and process ancestry.");
                ui.add(egui::TextEdit::singleline(&mut draft.from).font(theme::mono(14.)).desired_width(209.).hint_text("YYYY-MM-DD hh:mm:ss"));
                ui.colored_label(theme::DIM, "Optional end (UTC)")
                    .on_hover_text("Include events through this time. Later activity is excluded from the hunt and frequency tests.");
                ui.add(egui::TextEdit::singleline(&mut draft.to).font(theme::mono(14.)).desired_width(209.).hint_text("No end date"));
                if ui.button("All dates").clicked() {
                    draft.from.clear();
                    draft.to.clear();
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(theme::DIM, "Leave the end blank to include all available events from the cutoff.");
                if let Some(row) = app.selected.and_then(|i| app.t.rows.get(i)).filter(|r| r.secs.is_finite()) {
                    if ui.small_button("From selected event").clicked() {
                        draft.from = row.ts.to_string();
                    }
                }
                if let Some((a, b)) = app.window.filter(|(a, b)| a.is_finite() && b.is_finite()) {
                    if ui.small_button("Use timeline range").clicked() {
                        draft.from = data::clock(a, true);
                        draft.to = data::clock(b.ceil(), true);
                    }
                }
            });
            ui.separator();
            if w >= 790. {
                ui.horizontal_top(|ui| {
                    ui.vertical(|ui| {
                        ui.set_width(w - 366.);
                        draft.rules(ui, &app.lab.rules, height);
                    });
                    ui.add_space(7.);
                    ui.vertical(|ui| {
                        ui.set_width(305.);
                        draft.statistics(ui);
                    });
                });
            } else {
                draft.statistics(ui);
                ui.separator();
                draft.rules(ui, &app.lab.rules, 165.);
            }
        });
        ui.separator();
        let valid = draft.validate();
        match &valid {
            Err(s) => {
                ui.colored_label(theme::EMBER, s);
            }
            Ok(scope) => {
                ui.colored_label(
                    theme::TRAIL,
                    format!(
                        "{}   /   {} rules   /   {} statistical tests",
                        scope.label(),
                        draft.enabled.iter().filter(|v| **v).count(),
                        scope.processes as usize + scope.pairs as usize
                    ),
                );
            }
        }
        ui.horizontal_wrapped(|ui| {
            let resp = ui.add_enabled(
                valid.is_ok(),
                egui::Button::new(RichText::new("Run hunt  →").font(theme::strong(15.)).color(theme::INK_DEEP)).min_size(vec2(154., 34.)).fill(theme::EMBER),
            );
            #[cfg(test)]
            {
                app.lab.confirm_at = Some(resp.rect.center());
            }
            run = resp.clicked();
            cancel = ui.button("Cancel").clicked();
            if w >= 675. {
                ui.colored_label(theme::DIM, "Rule switches are saved on Run. Timeline filters do not limit this hunt.");
            }
        });
    });
    if run {
        if let Ok(scope) = draft.validate() {
            if draft.enabled.iter().zip(&app.lab.rules).any(|(on, r)| *on != r.on) {
                for (on, r) in draft.enabled.into_iter().zip(&mut app.lab.rules) {
                    r.on = on;
                }
                app.lab.touched(app.time);
            }
            app.lab.scope = scope;
            if app.host != draft.host {
                actions.push(Action::Host(draft.host));
            }
            if scope.statistical() {
                app.lab.chosen = Chosen::All;
            }
            actions.push(Action::Fire);
        }
    } else if !cancel && !reply.should_close() {
        app.lab.prepare = Some(draft);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dates_are_inclusive_and_statistics_need_a_baseline_boundary() {
        let mut draft = Draft {
            from: String::new(),
            to: String::new(),
            host: None,
            enabled: vec![false],
            processes: true,
            pairs: false,
            problems: vec![None],
            find: String::new(),
        };
        assert!(draft.validate().is_err());
        draft.from = "2019-07-19 14:45:00".into();
        draft.to = "2019-07-19 15:05:00".into();
        let scope = draft.validate().unwrap();
        assert!(scope.label().ends_with("20 min"));
        assert!(!scope.timed(data::secs_of("2019-07-19T14:44:59.999999Z")));
        assert!(scope.timed(data::secs_of("2019-07-19T14:45:00Z")));
        assert!(scope.timed(data::secs_of("2019-07-19T15:05:00Z")));
        assert!(!scope.timed(data::secs_of("2019-07-19T15:05:00.000001Z")));
        draft.to = "2019-07-19".into();
        let scope = draft.validate().unwrap();
        assert!(scope.timed(data::secs_of("2019-07-19T23:59:59.999999Z")));
        assert!(!scope.timed(data::secs_of("2019-07-20T00:00:00.000000Z")));
        draft.to = "2019-07-18".into();
        assert!(draft.validate().is_err());
        draft.to = "unparseable".into();
        assert!(draft.validate().is_err());
        draft.to.clear();
        draft.processes = false;
        assert!(draft.validate().is_err());
        draft.enabled[0] = true;
        assert!(draft.validate().is_ok());
    }
}
