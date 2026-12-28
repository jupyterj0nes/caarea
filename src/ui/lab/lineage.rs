//! Parent is always on the left on screen. Only the family table's first
//! operator reverses the order on disk.
use super::guide::Platform;
use super::*;
use egui::{Button, RichText, TextEdit};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    #[default]
    Parents,
    Children,
    Never,
}
impl Kind {
    fn title(self) -> &'static str {
        match self {
            Self::Parents => "Allowed parents",
            Self::Children => "Allowed children",
            Self::Never => "Forbidden pair",
        }
    }
    fn detail(self) -> &'static str {
        match self {
            Self::Parents => "Flag a different parent",
            Self::Children => "Flag any other child",
            Self::Never => "Flag this exact link",
        }
    }
    fn headings(self) -> (&'static str, &'static str) {
        match self {
            Self::Parents => ("ALLOWED PARENTS", "CHILD PROCESS"),
            Self::Children => ("PARENT PROCESS", "ALLOWED CHILDREN"),
            Self::Never => ("PARENT PROCESS", "FORBIDDEN CHILDREN"),
        }
    }
    fn color(self) -> Color32 {
        match self {
            Self::Parents => theme::TRAIL,
            Self::Children => theme::SNOW,
            Self::Never => theme::EMBER,
        }
    }
    pub(super) fn sentence(self, parent: &str, child: &str) -> String {
        let ps = parent.split(',').map(str::trim).collect::<Vec<_>>().join(" or ");
        let cs = child.split(',').map(str::trim).collect::<Vec<_>>().join(" or ");
        match self {
            Self::Parents => format!("Flag {cs} when the parent is outside this list ({ps})."),
            Self::Children => format!("Flag a child of {ps} unless the child is {cs}."),
            Self::Never => format!("Flag a direct launch of {cs} by {ps}."),
        }
    }
    pub(super) fn fact(self, parent: &str, child: &str) -> String {
        match self {
            Self::Parents => format!("{child} < {parent}"),
            Self::Children => format!("{parent} > {child}"),
            Self::Never => format!("{parent} ! {child}"),
        }
    }
}

pub(super) fn split(text: &str) -> Option<(Kind, &str, &str)> {
    // Do not normalize compound rules, notes, or nonstandard spacing on display.
    if text.contains(['#', '\n', '\r']) || text.matches(['<', '>', '!']).count() != 1 {
        return None;
    }
    if let Some((child, parent)) = text.split_once(" < ") {
        return Some((Kind::Parents, parent, child));
    }
    if let Some((parent, child)) = text.split_once(" > ") {
        return Some((Kind::Children, parent, child));
    }
    text.split_once(" ! ").map(|(p, c)| (Kind::Never, p, c))
}
fn valid(text: &str) -> bool {
    text.split(',').map(str::trim).all(|s| !s.is_empty() && !s.contains(['<', '>', '!', '#', '/', '\\', '\r', '\n']))
}

#[derive(Default)]
pub(super) struct Draft {
    kind: Kind,
    parent: String,
    child: String,
}

impl Draft {
    fn scoped_rule(&self, platform: Platform) -> Option<Rule> {
        let mut rule = self.rule()?;
        rule.conds.push(platform.scope());
        Some(rule)
    }

    fn rule(&self) -> Option<Rule> {
        if !valid(&self.parent) || !valid(&self.child) {
            return None;
        }
        let clean = |s: &str| s.split(',').map(str::trim).collect::<Vec<_>>().join(", ");
        let (p, c) = (clean(&self.parent), clean(&self.child));
        if self.kind == Kind::Never && !p.split(", ").any(|a| c.split(", ").any(|b| !a.eq_ignore_ascii_case(b))) {
            return None;
        }
        let mut r = Rule::blank(1);
        let target = if self.kind == Kind::Parents { &c } else { &p };
        let base = target.split(',').next()?.to_ascii_uppercase();
        let base = base.strip_suffix(".EXE").unwrap_or(&base).chars().map(|v| if v.is_ascii_alphanumeric() { v } else { '-' }).collect::<String>();
        let tag = match self.kind {
            Kind::Parents => "PARENTS",
            Kind::Children => "CHILDREN",
            Kind::Never => "FORBIDDEN",
        };
        r.id = format!("{base}-{tag}");
        r.title = self.kind.sentence(&p, &c);
        r.why = "Review the process path, account, command line and site-specific exceptions before drawing conclusions.".into();
        r.conds = vec![Cond::new(Field::Family, Op::Is, &self.kind.fact(&p, &c))];
        Some(r)
    }
}

// A separate draft per platform and relationship keeps edits across tab switches.
#[derive(Default)]
pub(super) struct Workspace {
    kind: Kind,
    slots: [Option<Draft>; 6],
}
impl Workspace {
    fn slot(&mut self, platform: Platform) -> &mut Option<Draft> {
        &mut self.slots[3 * (platform as usize) + self.kind as usize]
    }
}

// The first examples fit in the two editors. The remaining choices come from
// the same family tables as the startup guide, including local exceptions.
fn presets(platform: Platform, kind: Kind, table: &rules::Table) -> Vec<(String, String)> {
    let mut list = Vec::new();
    let mut add = |p: &str, c: &str| {
        let pair = (p.to_owned(), c.to_owned());
        if !list.contains(&pair) {
            list.push(pair);
        }
    };
    match (platform, kind) {
        (Platform::Windows, Kind::Parents) => add("wininit.exe", "lsass.exe"),
        (Platform::Windows, Kind::Children) => add("lsass.exe", "werfault.exe"),
        (Platform::Windows, Kind::Never) => add("w3wp.exe", "cmd.exe, powershell.exe, pwsh.exe"),
        (Platform::Linux, Kind::Parents) => add("systemd", "systemd-journald"),
        (Platform::Linux, Kind::Children) => add("cron", "sh, bash, dash, sendmail, postdrop, run-parts"),
        (Platform::Linux, Kind::Never) => add("nginx, apache2, httpd", "sh, bash, dash, zsh, ksh"),
    }
    match kind {
        Kind::Parents => {
            for (child, parents) in &table.expected {
                add(&parents.join(", "), child);
            }
        }
        Kind::Children => {
            for (parent, children) in &table.allowed {
                add(parent, &children.join(", "));
            }
        }
        Kind::Never => {
            for (parents, children) in &table.never {
                add(&parents.join(", "), &children.join(", "));
            }
        }
    }
    list
}

fn choice(ui: &mut egui::Ui, k: Kind, active: bool, width: f32, time: f64) -> egui::Response {
    let (b, response) = ui.allocate_exact_size(vec2(width, 99.), Sense::click());
    let p = ui.painter().with_clip_rect(b);
    let col = k.color();
    p.rect_filled(
        b,
        10.,
        theme::mix(
            theme::PANEL,
            col,
            if active {
                0.12
            } else if response.hovered() {
                0.06
            } else {
                0.
            },
        ),
    );
    p.rect_stroke(b, 10., Stroke::new(if active { 1.8 } else { 1. }, if active || response.hovered() { col } else { theme::LINE }), egui::StrokeKind::Inside);
    let pos = b.min + vec2(20., 23.);
    for s in [-1., 1.] {
        let l = pos + vec2(0., if k == Kind::Parents { s * 9. } else { 0. });
        let r = pos + vec2(59., if k == Kind::Children { s * 9. } else { 0. });
        let path = [l, l + vec2(21., 0.), r - vec2(21., 0.), r];
        p.add(egui::Shape::line(path.to_vec(), Stroke::new(1.5, tint(col, 0.68))));
        for node in [l, r] {
            p.circle_filled(node, 4., col);
        }
        if active {
            let at = fx::along(&path, (time * 0.68).fract() as f32);
            fx::glow_disc(&p, at, 15., tint(col, 0.6));
            fx::diamond(&p, at, 3., theme::WOOL);
        }
        if k == Kind::Never {
            p.line_segment([pos + vec2(24., s * 6.), pos + vec2(36., -s * 6.)], Stroke::new(2., col));
        }
    }
    let dot = pos2(b.right() - 21., pos.y);
    p.circle_stroke(dot, 7., Stroke::new(1.4, if active { col } else { theme::DIM }));
    if active {
        p.circle_filled(dot, 4., col);
    }
    p.text(b.min + vec2(15., 54.), Align2::LEFT_CENTER, k.title(), theme::strong(17.), theme::WOOL);
    p.text(b.min + vec2(15., 79.), Align2::LEFT_CENTER, k.detail(), theme::sans(14.), if active { col } else { theme::DIM });
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn field(ui: &mut egui::Ui, title: &str, text: &mut String, width: f32, left: bool, suggest: Option<Platform>) {
    ui.vertical(|ui| {
        ui.set_width(width);
        ui.label(caption(title));
        let before = text.clone();
        let input = TextEdit::singleline(text).font(theme::mono(15.)).desired_width(width - 20.).margin(egui::Margin::symmetric(10, 9)).hint_text(if left {
            "Parent name"
        } else {
            "Child name"
        });
        let response = ui.add(input);
        if response.changed() && text.contains(['!', '<', '>', '#', '\n', '\r']) {
            *text = before;
            ui.colored_label(theme::BROOM, "Use process names only.");
        }
        if let Some(platform) = suggest {
            let hints = match (platform, left) {
                (Platform::Windows, true) => ["wininit.exe", "services.exe", "w3wp.exe"],
                (Platform::Windows, false) => ["cmd.exe", "powershell.exe", "svchost.exe"],
                (Platform::Linux, true) => ["systemd", "sshd", "nginx"],
                (Platform::Linux, false) => ["bash", "sh", "systemd-logind"],
            };
            ui.horizontal_wrapped(|ui| {
                for hint in hints {
                    let mut list = text.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect::<Vec<_>>();
                    let pos = list.iter().position(|v| v.eq_ignore_ascii_case(hint));
                    let name = if pos.is_some() { format!("✓ {hint}") } else { format!("+ {hint}") };
                    let col = if pos.is_some() { theme::TRAIL } else { theme::SNOW };
                    if ui
                        .add(Button::new(RichText::new(name).font(theme::mono(12.)).color(col)).fill(tint(col, 0.08)).corner_radius(6).min_size(vec2(0., 27.)))
                        .clicked()
                    {
                        if let Some(i) = pos {
                            list.remove(i);
                        } else {
                            list.push(hint.to_owned());
                        }
                        *text = list.join(", ");
                    }
                }
            });
        }
    });
}

fn fields(ui: &mut egui::Ui, k: Kind, parent: &mut String, child: &mut String, suggest: Option<Platform>) {
    let (l, r) = k.headings();
    let w = ui.available_width();
    if w < 490. {
        field(ui, l, parent, w, true, suggest);
        ui.add_space(6.);
        field(ui, r, child, w, false, suggest);
        return;
    }
    ui.horizontal_top(|ui| {
        let half = (w - 66.) * 0.5;
        field(ui, l, parent, half, true, suggest);
        ui.vertical(|ui| {
            ui.add_space(19.);
            ui.label(RichText::new("→").font(theme::strong(27.)).color(k.color()));
        });
        field(ui, r, child, half, false, suggest);
    });
}

pub(super) fn edit(ui: &mut egui::Ui, text: &mut String) {
    let Some((k, parent, child)) = split(text) else { return };
    let (mut p, mut c) = (parent.to_string(), child.to_string());
    fields(ui, k, &mut p, &mut c, None);
    if p != parent || c != child {
        *text = k.fact(&p, &c);
    }
}

pub(super) fn show(app: &mut App, ui: &mut egui::Ui) {
    let lab = &mut app.lab;
    let time = if app.motion { app.time } else { 0. };
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("Process rules").font(theme::strong(22.)).color(theme::WOOL));
        lab.platform.switch(ui);
        if ui.button("Startup guide →").clicked() {
            lab.chosen = Chosen::Guide;
        }
    });
    ui.add_space(5.);
    ui.label(caption("1    CHOOSE WHAT TO FLAG"));
    let width = ui.available_width();
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 10.;
        let w = if width < 650. { width } else { (width - 22.) / 3. };
        for k in [Kind::Parents, Kind::Children, Kind::Never] {
            if choice(ui, k, k == lab.draft.kind, w, time).clicked() {
                lab.draft.kind = k;
            }
        }
    });
    ui.add_space(11.);
    let platform = lab.platform;
    let kind = lab.draft.kind;
    let table = lab
        .rules
        .iter()
        .find(|r| r.id.eq_ignore_ascii_case(platform.id()))
        .and_then(|r| r.conds.iter().find(|c| c.field == Field::Family))
        .map_or_else(|| rules::Table::of(&platform.defaults()), |c| rules::Table::of(&c.text));
    let choices = presets(platform, kind, &table);
    let slot = lab.draft.slot(platform);
    let d = slot.get_or_insert_with(|| Draft { kind, parent: choices[0].0.clone(), child: choices[0].1.clone() });
    ui.horizontal_wrapped(|ui| {
        ui.label(caption("2    EDIT A PRESET"));
        let title = |p: &str, c: &str| format!("{}  →  {}", short(p, 25), short(c, 30));
        let current = choices.iter().position(|(p, c)| p == &d.parent && c == &d.child);
        egui::ComboBox::from_id_salt(("presets", platform, kind as usize))
            .width(ui.available_width().min(455.))
            .selected_text(current.map_or_else(|| "Custom".to_owned(), |i| title(&choices[i].0, &choices[i].1)))
            .show_ui(ui, |ui| {
                for (i, (p, c)) in choices.iter().enumerate() {
                    if ui.selectable_label(Some(i) == current, title(p, c)).on_hover_text(format!("{p} → {c}")).clicked() {
                        d.parent = p.clone();
                        d.child = c.clone();
                    }
                }
            });
        if ui.small_button("Reset preset").clicked() {
            d.parent = choices[0].0.clone();
            d.child = choices[0].1.clone();
        }
    });
    egui::Frame::new().fill(theme::PANEL).corner_radius(9).inner_margin(13).show(ui, |ui| {
        ui.set_width(ui.available_width());
        fields(ui, d.kind, &mut d.parent, &mut d.child, Some(platform));
    });
    ui.add_space(9.);
    let rule = d.scoped_rule(platform);
    let note = if let Some(r) = &rule {
        r.title.clone()
    } else if d.parent.is_empty() || d.child.is_empty() {
        "Enter names on both sides. Separate alternatives with commas.".into()
    } else {
        "Use different process names, without paths or empty entries.".into()
    };
    ui.label(RichText::new(note).font(theme::strong(16.)).color(if rule.is_some() { d.kind.color() } else { theme::DIM }));
    ui.colored_label(
        theme::DIM,
        match (platform, kind) {
            (Platform::Linux, Kind::Children) => "Strict policy. Check local shells, PAM hooks and mailers before enabling.",
            (Platform::Linux, _) => "Linux audit and accounting starts with a named parent. Check local systemd units and exceptions.",
            _ => "Windows process starts with a named parent. Check host and version exceptions.",
        },
    );
    ui.add_space(8.);
    let mut save = false;
    let mut cancel = false;
    ui.horizontal_wrapped(|ui| {
        let button = Button::new(RichText::new("Create rule & preview  →").font(theme::strong(14.)).color(theme::INK_DEEP))
            .fill(theme::TRAIL)
            .corner_radius(8)
            .min_size(vec2(220., 38.));
        save = ui.add_enabled(rule.is_some(), button).clicked();
        if ui.button("Clear").clicked() {
            d.child.clear();
            d.parent.clear();
        }
        cancel = ui.button("Cancel").clicked();
    });
    if cancel {
        *slot = None;
        lab.chosen = Chosen::All;
    } else if save {
        if let Some(rule) = rule {
            *slot = None;
            builder::create(lab, builder::Template::Lineage(rule), app.time);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::guide::Platform;
    use super::*;
    fn timeline() -> Timeline {
        let mut t = Timeline::default();
        for (creator, child, artifact) in [
            (r"C:\Windows\System32\inetsrv\W3WP.EXE", "cmd.exe", "evtx:4688"),
            ("w3wp.exe", "powershell.exe", "evtx:sysmon:1"),
            ("explorer.exe", "cmd.exe", "evtx:4688"),
            ("w3wp.exe", "site.exe", "evtx:4688"),
            ("w3wp.exe", "cmd.exe", "wer"),
            ("", "cmd.exe", "evtx:4688"),
            ("cmd.exe", "cmd.exe", "evtx:4688"),
        ] {
            t.rows.push(data::Row { process: child.into(), parent: creator.into(), artifact: artifact.into(), ..Default::default() });
        }
        t
    }
    #[test]
    fn switching_preserves_six_editable_presets_and_their_platform_scope() {
        let mut state = Workspace::default();
        for platform in [Platform::Windows, Platform::Linux] {
            let table = rules::Table::of(&platform.defaults());
            for kind in [Kind::Parents, Kind::Children, Kind::Never] {
                state.kind = kind;
                let choices = presets(platform, kind, &table);
                assert!(!choices.is_empty());
                for (parent, child) in choices {
                    let draft = Draft { kind, parent, child };
                    let r = draft.scoped_rule(platform).unwrap();
                    assert_eq!(r.conds[1].text, if platform == Platform::Linux { "linux:" } else { "evtx:" });
                    assert!(rules::problem(&r).is_none(), "{}", r.conds[0].text);
                }
                let slot = state.slot(platform);
                assert!(slot.is_none());
                *slot = Some(Draft { kind, parent: platform.id().into(), child: "local".into() });
            }
        }
        for platform in [Platform::Linux, Platform::Windows] {
            for kind in [Kind::Never, Kind::Parents, Kind::Children] {
                state.kind = kind;
                let draft = state.slot(platform).as_ref().unwrap();
                assert_eq!(draft.parent, platform.id());
                assert_eq!(draft.kind, kind);
            }
        }
    }

    #[test]
    fn the_three_relationships_have_different_meanings_and_keep_parent_on_the_left() {
        let t = timeline();
        for (kind, fact, rows) in [
            (Kind::Parents, "cmd.exe, powershell.exe < w3wp.exe", vec![2]),
            (Kind::Children, "w3wp.exe > cmd.exe, powershell.exe", vec![3]),
            (Kind::Never, "w3wp.exe ! cmd.exe, powershell.exe", vec![0, 1]),
        ] {
            let draft = Draft { kind, parent: "w3wp.exe".into(), child: "cmd.exe,powershell.exe".into() };
            let rule = draft.rule().unwrap();
            assert_eq!(rule.conds[0].text, fact);
            assert_eq!(split(fact), Some((kind, "w3wp.exe", "cmd.exe, powershell.exe")));
            assert_eq!(rules::fire(&[rule], &t, None).iter().map(|h| h.row).collect::<Vec<_>>(), rows);
        }
    }

    #[test]
    fn the_wizard_rejects_empty_ambiguous_and_impossible_forbidden_pairs() {
        for child in ["", "cmd.exe,", "a.exe,,b.exe", "x # y", "a > b", "a ! b", "a < b", r"C:\x.exe", "W3WP.EXE"] {
            let d = Draft { kind: Kind::Never, parent: "w3wp.exe".into(), child: child.into() };
            assert!(d.rule().is_none(), "{child}");
        }
        for s in ["a < b\nc > d", "a < b\n", "# a ! b", "a > b ! c", "a!b", "a > b\r\n"] {
            assert!(split(s).is_none());
        }
    }

    #[test]
    fn an_unfinished_process_draft_does_not_run_or_change_the_rule_library() {
        let mut lab = Lab::open(None);
        let before = lab.rules.clone();
        lab.chosen = Chosen::Lineage;
        lab.draft.kind = Kind::Never;
        *lab.draft.slot(Platform::Windows) = Some(Draft { kind: Kind::Never, parent: "w3wp.exe".into(), child: "cmd.exe".into() });
        assert!(!lab.can_fire());
        assert_eq!(lab.rules, before);
        let r = lab.draft.slot(Platform::Windows).as_ref().unwrap().rule().unwrap();
        for _ in 0..2 {
            builder::create(&mut lab, builder::Template::Lineage(r.clone()), 2.);
        }
        assert!(lab.can_fire());
        assert_eq!(lab.rules[..before.len()], before);
        assert_eq!(lab.rules.last().unwrap().id, "W3WP-FORBIDDEN-2");
    }
}
