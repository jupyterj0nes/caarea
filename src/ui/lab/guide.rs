//! Interactive Windows and systemd startup reference. The map shows common paths;
//! the lookup and the rule generator use the analyst's actual family table.
use super::*;
use egui::{Button, Pos2, RichText, TextEdit};
use rules::Table;

#[derive(Default)]
pub(super) struct Guide {
    selected: String,
    node: Option<usize>,
    search: String,
    parent: String,
    defaults: bool,
    // Keep the text this edit started from so switching to the full rule and
    // back can never overwrite changes made there with an older draft.
    edit: Option<(String, String)>,
    #[cfg(test)]
    pub(super) create_at: Option<Pos2>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Platform {
    #[default]
    Windows,
    Linux,
}

impl Platform {
    pub(super) fn switch(&mut self, ui: &mut egui::Ui) {
        ui.selectable_value(self, Self::Windows, "Windows");
        ui.selectable_value(self, Self::Linux, "Linux · systemd");
    }
    pub(super) fn id(self) -> &'static str {
        match self {
            Self::Windows => "WINDOWS-FAMILY-TREE",
            Self::Linux => "LINUX-FAMILY-TREE",
        }
    }
    pub(super) fn defaults(self) -> String {
        match self {
            Self::Windows => rules::windows_family(),
            Self::Linux => rules::linux_family(),
        }
    }
    pub(super) fn scope(self) -> Cond {
        Cond::new(
            Field::Artifact,
            Op::StartsWith,
            match self {
                Self::Linux => "linux:",
                Self::Windows => "evtx:",
            },
        )
    }
}

// Dependencies, sockets and targets do not imply parentage. The map starts at
// userspace PID 1 and illustrates direct launches in a typical configuration.
type Node = (&'static str, &'static str, usize, f32, Option<usize>);
const LINUX: &[Node] = &[
    ("systemd", "PID 1 · system manager", 0, 3., None),
    ("systemd-journald", "Journal", 1, 0., Some(0)),
    ("systemd-udevd", "Device events", 1, 1., Some(0)),
    ("systemd-logind", "Sessions", 1, 2., Some(0)),
    ("cron", "Scheduled jobs", 1, 3., Some(0)),
    ("sh", "Default job shell", 2, 3., Some(4)),
    ("systemd", "Per-user manager", 1, 4., Some(0)),
    ("dbus-broker-launch", "Session bus launcher", 2, 4., Some(6)),
    ("dbus-broker", "Session bus", 3, 4., Some(7)),
    ("sshd", "SSH listener", 1, 5.5, Some(0)),
    ("sshd-session", "OpenSSH 9.8+", 2, 5.5, Some(9)),
    ("sshd-auth", "OpenSSH 10+ auth", 3, 5., Some(10)),
    ("bash", "Example login shell", 3, 6., Some(10)),
];

// Typical boot and interactive logon, not a reconstruction of a particular boot.
// Alternate parents and site-specific changes are shown in the lookup below.
const NODES: &[Node] = &[
    ("System", "Kernel", 0, 2.5, None),
    ("smss.exe", "Initial manager", 1, 2.5, Some(0)),
    ("autochk.exe", "BootExecute", 2, 0.0, Some(1)),
    ("smss.exe", "Session 0", 2, 2.0, Some(1)),
    ("csrss.exe", "System runtime", 3, 1.0, Some(3)),
    ("wininit.exe", "System startup", 3, 2.0, Some(3)),
    ("services.exe", "Service manager", 4, 1.0, Some(5)),
    ("svchost.exe", "Service host", 5, 0.5, Some(6)),
    ("spoolsv.exe", "Print spooler", 5, 1.5, Some(6)),
    ("lsass.exe", "Authentication", 4, 2.0, Some(5)),
    ("smss.exe", "User session", 2, 4.0, Some(1)),
    ("csrss.exe", "User runtime", 3, 3.5, Some(10)),
    ("winlogon.exe", "Sign-in", 3, 4.5, Some(10)),
    ("LogonUI.exe", "Credentials UI", 4, 4.0, Some(12)),
    ("userinit.exe", "User startup", 4, 5.0, Some(12)),
    ("explorer.exe", "Desktop shell", 5, 5.0, Some(14)),
];

fn pick(g: &mut Guide, name: &str) {
    g.node = None;
    g.selected = name.to_ascii_lowercase();
    g.search.clear();
    g.parent.clear();
    g.edit = None;
}

fn map(ui: &mut egui::Ui, g: &mut Guide, time: f64, platform: Platform) {
    let (nodes, columns, pitch) = match platform {
        Platform::Windows => (NODES, 6., 44.),
        Platform::Linux => (LINUX, 4., 37.),
    };
    egui::ScrollArea::horizontal().id_salt(("boot_map", platform)).show(ui, |ui| {
        let (r, _) = ui.allocate_exact_size(vec2(ui.available_width().max(935.0), 270.0), Sense::hover());
        let p = ui.painter().with_clip_rect(r.intersect(ui.clip_rect()));
        p.rect_filled(r, 10., theme::INK_DEEP);
        let step = (r.width() - 16.) / columns;
        let mut path = vec![false; nodes.len()];
        let at = g.node.or_else(|| nodes.iter().position(|v| v.0.eq_ignore_ascii_case(&g.selected)));
        let mut current = at;
        while let Some(i) = current {
            path[i] = true;
            current = nodes[i].4;
        }
        let centers: Vec<Pos2> = nodes.iter().map(|n| r.min + vec2(8. + step * (n.2 as f32 + 0.5), 24. + pitch * n.3)).collect();
        let width = (step - 32.).min(197.);
        for (i, node) in nodes.iter().enumerate() {
            if let Some(j) = node.4 {
                let left = centers[j] + vec2(width / 2., 0.);
                let right = centers[i] - vec2(width / 2., 0.);
                let mid = (left.x + right.x) / 2.;
                let points = [
                    left,
                    pos2(mid - 6., left.y),
                    pos2(mid, left.y + (right.y - left.y).clamp(-6., 6.)),
                    pos2(mid, right.y - (right.y - left.y).clamp(-6., 6.)),
                    pos2(mid + 6., right.y),
                    right,
                ];
                let col = if path[i] { theme::TRAIL } else { theme::TRACE };
                p.add(egui::Shape::line(points.to_vec(), Stroke::new(if path[i] { 2.4 } else { 1.2 }, col)));
                let light = fx::along(&points, ((time * 0.52 + i as f64 * 0.138).fract()) as f32);
                fx::glow_disc(&p, light, 9., tint(col, 0.65));
                p.circle_filled(light, 2.4, if path[i] { theme::WOOL } else { theme::DUSK });
                for dy in [-3., 3.] {
                    p.line_segment([right - vec2(5., dy), right], Stroke::new(1.3, col));
                }
            }
        }
        for (i, (name, role, ..)) in nodes.iter().enumerate() {
            let b = Rect::from_center_size(centers[i], vec2(width, f32::min(39., pitch - 2.)));
            let hit = ui.interact(b, ui.scope_id().with(("boot", platform, i)), Sense::click()).on_hover_cursor(egui::CursorIcon::PointingHand);
            let active = Some(i) == at;
            let col = if active {
                theme::EMBER
            } else if path[i] || hit.hovered() {
                theme::TRAIL
            } else {
                theme::LINE
            };
            if active {
                fx::halo(&p, b, col, 0.65);
            }
            p.rect_filled(
                b,
                8.,
                if active {
                    theme::EMBER
                } else if path[i] {
                    theme::TRAIL_DEEP
                } else {
                    theme::PANEL
                },
            );
            p.rect_stroke(b, 8., Stroke::new(1.3, col), egui::StrokeKind::Inside);
            p.text(
                b.center() - vec2(0., 8.),
                Align2::CENTER_CENTER,
                name,
                theme::mono(if width < 134. { 12. } else { 14. }),
                if active { theme::INK_DEEP } else { theme::WOOL },
            );
            p.text(b.center() + vec2(0., 9.), Align2::CENTER_CENTER, role, theme::sans(11.5), if active { theme::INK } else { theme::DIM });
            if hit.clicked() {
                pick(g, name);
                g.node = Some(i);
            }
        }
    });
}

fn names(table: &Table) -> BTreeSet<&str> {
    let mut list = BTreeSet::new();
    for (name, related) in table.expected.iter().chain(&table.allowed) {
        list.insert(name.as_str());
        list.extend(related.iter().map(String::as_str));
    }
    for (a, b) in &table.never {
        list.extend(a.iter().chain(b).map(String::as_str));
    }
    list
}
use std::collections::BTreeSet;

fn expected<'a>(table: &'a Table, child: &str) -> Option<&'a [String]> {
    table.expected.iter().find(|(name, _)| name == child).map(|(_, names)| names.as_slice())
}

fn check(table: &Table, child: &str, parent: &str) -> (Color32, String) {
    if child == parent {
        return (theme::DIM, "Same-name starts are skipped by the family rule.".into());
    }
    if let Some(why) = table.broken(child, parent) {
        return (theme::EMBER, format!("Flagged  /  {why}"));
    }
    if expected(table, child).is_some() || table.allowed.iter().any(|(p, _)| p == parent) {
        (theme::TRAIL, "Listed relationship. No conflict with this table.".into())
    } else {
        (theme::DIM, "No matching restriction. This table cannot confirm that the pair is typical.".into())
    }
}

fn action(ui: &mut egui::Ui, label: &str) -> egui::Response {
    ui.add(Button::new(RichText::new(label).font(theme::strong(13.)).color(theme::INK_DEEP)).fill(theme::TRAIL).corner_radius(6).min_size(vec2(145., 30.)))
}

/// Keep the rest of the analyst's table byte-for-byte, including comments.
/// A grouped left side or repeated definition needs the full editor.
fn revised(text: &str, child: &str, value: &str) -> Result<String, &'static str> {
    let names: Vec<_> = value.split(',').map(str::trim).collect();
    if names.iter().any(|s| s.is_empty() || s.contains(['<', '>', '!', '#', '/', '\\', '\r', '\n'])) {
        return Err("Use comma-separated process names, without paths.");
    }
    let mut changed = false;
    let mut out = String::new();
    for line in text.split_inclusive('\n') {
        if let Some((left, _)) = line.split_once('<') {
            if !left.trim_start().starts_with('#') && left.split(',').any(|s| s.trim().eq_ignore_ascii_case(child)) {
                if changed || left.contains(',') {
                    return Err("Use Edit full rule for grouped or repeated definitions.");
                }
                changed = true;
                out.push_str(left);
                out.push_str("< ");
                out.push_str(&names.join(", "));
                out.push_str(&line[line.trim_end_matches(['\r', '\n']).len()..]);
                continue;
            }
        }
        out.push_str(line);
    }
    if !changed {
        return Err("This relationship is missing. Open the full rule.");
    }
    Ok(out)
}

fn explain(child: &str) -> &'static str {
    match child {
        "systemd" => "PID 1 manages system services. A separate systemd instance may manage each user session. Unit order and parentage are different.",
        "systemd-journald" => "The journal collects messages. Check journald namespaces and overrides before treating another creator as unusual.",
        "systemd-udevd" => "The device manager runs udev rules. Review local rules before classifying a helper process.",
        "systemd-logind" => "Logind tracks seats and sessions. PID 1 starts the user manager via user@.service.",
        "cron" | "crond" | "sh" => "Check SHELL, PAM modules, job wrappers and mailers before enabling the restrictive cron policy.",
        "sshd" | "sshd-session" | "sshd-auth" | "bash" => {
            "OpenSSH 9.8 split the listener and session handler. OpenSSH 10 added an authentication helper. Older packages and alternate shells differ."
        }
        "dbus-broker-launch" | "dbus-broker" => "Some user sessions use dbus-broker. Other installations use dbus-daemon or have no user bus.",

        "smss.exe" => "The first Session Manager creates a temporary SMSS for each session. Session 0 starts Wininit. Interactive sessions start Winlogon.",
        "system" => "System creates the initial Session Manager during startup. The kernel process may have no corresponding creation event.",
        "autochk.exe" => "Session Manager runs the configured BootExecute checks before starting the sessions. Verify BootExecute on this machine.",
        "csrss.exe" => "Each session gets its own client/server runtime. Its short-lived parent SMSS may already have exited when you collect evidence.",
        "logonui.exe" => "Winlogon starts the credential interface when needed. Its lifetime depends on the interactive sign-in method.",
        "wininit.exe" => "Windows initialization starts the service manager and security processes in the system session.",
        "winlogon.exe" => "Winlogon manages interactive sign-in. Follow Userinit to see the desktop branch.",
        "services.exe" => "The Service Control Manager launches services, including groups hosted by svchost.exe.",
        "svchost.exe" => "Services may share a host or run in separate hosts. Verify the service configuration, account and image path.",
        "userinit.exe" => "Userinit prepares the user session and starts the desktop shell. It can exit before the desktop closes.",
        "explorer.exe" => "Explorer is a common desktop shell. This branch is illustrative. Check the configured shell and session.",
        "lsass.exe" => "The Local Security Authority handles authentication. Review the short list of children allowed by the table.",
        "spoolsv.exe" => "The print spooler normally runs as a service. Check the table for unusual children such as command shells.",
        _ => "Check the parent list, restrictions on children and forbidden pairs together. Confirm exceptions against the host configuration.",
    }
}

pub(super) fn show(app: &mut App, ui: &mut egui::Ui) {
    let lab = &mut app.lab;
    let mut open = false;
    let mut toggle = None;
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("Startup guide").font(theme::strong(21.)).color(theme::WOOL));
        lab.platform.switch(ui);
        let id = lab.platform.id();
        let g = match lab.platform {
            Platform::Windows => &mut lab.guide,
            Platform::Linux => &mut lab.linux_guide,
        };
        if let Some((i, rule)) = lab.rules.iter().enumerate().find(|(_, r)| r.id.eq_ignore_ascii_case(id)) {
            if rule.table() {
                ui.selectable_value(&mut g.defaults, false, "My table");
                if ui.selectable_value(&mut g.defaults, true, "Defaults").clicked() {
                    g.edit = None;
                }
                let mut on = rule.on;
                if ui.checkbox(&mut on, "Hunt this table").changed() {
                    toggle = Some((i, on));
                }
            }
            open = ui.button("Edit full rule →").clicked();
        } else {
            ui.label("Defaults");
        }
    });
    if let Some((i, on)) = toggle {
        lab.rules[i].on = on;
        lab.touched(app.time);
    }
    let platform = lab.platform;
    let entry = lab.rules.iter().position(|r| r.id.eq_ignore_ascii_case(platform.id()));
    let local = entry.and_then(|i| lab.rules[i].conds.iter().find(|c| c.field == Field::Family));
    let g = match platform {
        Platform::Windows => &mut lab.guide,
        Platform::Linux => &mut lab.linux_guide,
    };
    if g.edit.as_ref().is_some_and(|(_, original)| local.is_none_or(|c| &c.text != original)) {
        g.edit = None;
    }
    #[cfg(test)]
    {
        g.create_at = None;
    }
    if g.selected.is_empty() {
        pick(g, if platform == Platform::Linux { "systemd" } else { "smss.exe" });
    }
    let mut replacement = None;
    ui.colored_label(
        theme::DIM,
        match platform {
            Platform::Windows => "Session 0 starts services. Interactive sessions start Winlogon. Select a process to review its parents.",
            Platform::Linux => "Kernel → optional initramfs → systemd (PID 1). Example service and login paths vary by unit, distro and version.",
        },
    );
    let table = match local.filter(|_| !g.defaults) {
        Some(cond) => Table::of(&cond.text),
        None => Table::of(&platform.defaults()),
    };
    ui.add_space(6.);
    map(ui, g, if app.motion { app.time } else { 0. }, platform);
    ui.add_space(6.);
    let known = names(&table);
    ui.horizontal_wrapped(|ui| {
        ui.label(caption("LOOK UP"));
        let query = ui.add(TextEdit::singleline(&mut g.search).hint_text("Find any process in the table").desired_width(236.));
        let mut found = known.iter().filter(|v| v.contains(&g.search.trim().to_ascii_lowercase())).copied().collect::<Vec<_>>();
        let mut choose = None;
        egui::ComboBox::from_id_salt("catalogue").selected_text(format!("{} names", known.len())).show_ui(ui, |ui| {
            for n in &known {
                if ui.selectable_label(*n == g.selected, *n).clicked() {
                    choose = Some(*n);
                }
            }
        });
        if !g.search.trim().is_empty() {
            found.sort_by_key(|v| v.len());
            if query.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                choose = found.first().copied();
            }
            for s in found.iter().take(3) {
                if ui.button(*s).clicked() {
                    choose = Some(*s);
                }
            }
            if found.is_empty() {
                ui.colored_label(theme::DIM, "No process in this table");
            }
        }
        if let Some(name) = choose {
            pick(g, name);
        }
    });
    ui.add_space(5.);
    let parents = expected(&table, &g.selected);
    let mut new = None;
    egui::Frame::new().fill(theme::PANEL).corner_radius(9).inner_margin(12).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(&g.selected).font(theme::mono(18.)).color(theme::EMBER));
            if let Some(parents) = parents {
                ui.colored_label(theme::DIM, "Expected parents");
                for v in parents {
                    ui.label(RichText::new(v).font(theme::mono(13.)).color(theme::TRAIL));
                }
                if table.unread.is_empty() {
                    let create = action(ui, "Flag other parents");
                    #[cfg(test)]
                    {
                        g.create_at = Some(create.rect.center());
                    }
                    if let Some(cond) = local.filter(|_| !g.defaults) {
                        if ui.button("Edit parents").clicked() {
                            g.edit = Some((parents.join(", "), cond.text.clone()));
                        }
                    }
                    if create.clicked() {
                        new = Some(builder::Template::Expected(g.selected.clone(), parents.to_vec()));
                    }
                }
            } else {
                ui.colored_label(theme::DIM, "No fixed parent list for this process.");
            }
        });
        if let (Some((draft, _)), Some(cond)) = (&mut g.edit, local) {
            let mut cancel = false;
            ui.horizontal_wrapped(|ui| {
                ui.add(TextEdit::singleline(draft).desired_width(330.).font(theme::mono(13.)));
                match revised(&cond.text, &g.selected, draft) {
                    Ok(value) => {
                        if ui.button("Save to my table").clicked() {
                            replacement = Some(value);
                            cancel = true;
                        }
                    }
                    Err(note) => {
                        ui.colored_label(theme::BROOM, note);
                    }
                }
                cancel |= ui.button("Cancel").clicked();
            });
            if cancel {
                g.edit = None;
            }
        }
        if !table.unread.is_empty() {
            ui.colored_label(theme::BROOM, "This table contains invalid lines. Check the full rule before relying on it.");
        }
        if let Some((_, children)) = table.allowed.iter().find(|(parent, _)| parent == &g.selected) {
            ui.colored_label(theme::DIM, format!("May only start   {}", children.join(", ")));
        }
        for (_, children) in table.never.iter().filter(|(ps, _)| ps.contains(&g.selected)) {
            ui.colored_label(theme::DIM, format!("Flag when it starts   {}", children.join(", ")));
        }
        ui.add_space(4.);
        ui.horizontal_wrapped(|ui| {
            ui.label(caption("CHECK A PARENT"));
            ui.add(TextEdit::singleline(&mut g.parent).hint_text("Type a name or path").desired_width(206.).font(theme::mono(13.)));
            let parent = crate::hunt::tree::file_name(&g.parent).to_ascii_lowercase();
            if !parent.is_empty() {
                let (color, answer) = check(&table, &g.selected, &parent);
                ui.colored_label(color, answer);
                if !parent.contains([',', '\r', '\n']) && ui.button("+ Track this pair").clicked() {
                    new = Some(builder::Template::Pair(parent, g.selected.clone()));
                }
            }
        });
    });
    ui.add_space(6.);
    ui.colored_label(theme::WOOL, explain(&g.selected));
    ui.colored_label(
        theme::FAINT,
        "The map is a reference. A match is a lead to review. Only process starts with a known, different creator are checked by the family rule.",
    );
    if let (Some(i), Some(text)) = (entry, replacement) {
        if let Some(c) = lab.rules[i].conds.iter_mut().find(|c| c.field == Field::Family) {
            c.text = text;
            lab.touched(app.time);
        }
    }
    if open {
        if let Some(i) = entry {
            lab.open_rule(i);
        }
    }
    if let Some(template) = new {
        builder::create(lab, template, app.time);
        if platform == Platform::Linux {
            if let Chosen::Mine(i) = lab.chosen {
                lab.rules[i].conds.push(platform.scope());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_examples_follow_the_reference_policy_and_keep_session_boundaries() {
        let table = Table::of(&Platform::Linux.defaults());
        assert!(table.unread.is_empty());
        let mut edges = Vec::new();
        for (i, &(child, _, _, _, parent)) in LINUX.iter().enumerate() {
            if let Some(j) = parent {
                assert!(j < i);
                let name = LINUX[j].0;
                edges.push((name, child));
                assert_eq!(table.broken(child, name), None);
            } else {
                assert_eq!((i, child), (0, "systemd"));
            }
        }
        for edge in [("systemd", "systemd-journald"), ("sshd", "sshd-session"), ("sshd-session", "sshd-auth"), ("cron", "sh")] {
            assert!(edges.contains(&edge));
        }
        assert_eq!(check(&table, "sshd-session", "sshd").0, theme::TRAIL);
        assert_eq!(check(&table, "sshd-session", "bash").0, theme::EMBER);
    }

    #[test]
    fn boot_map_has_separate_session_managers_and_runtimes() {
        let path = |name| {
            let mut cursor = NODES.iter().position(|v| v.0 == name);
            let mut path = Vec::new();
            while let Some(i) = cursor {
                path.push(NODES[i].1);
                cursor = NODES[i].4;
                assert!(cursor.is_none_or(|parent| parent < i));
            }
            path
        };
        let login = path("explorer.exe");
        let system = path("svchost.exe");
        assert!(login.contains(&"User session") && !login.contains(&"Session 0"));
        assert!(system.contains(&"Session 0") && !system.contains(&"User session"));
        for branch in [login, system] {
            assert!(branch.contains(&"Initial manager"));
        }
        let runtimes: Vec<_> = NODES.iter().filter(|v| v.0 == "csrss.exe").map(|v| v.4).collect();
        assert_eq!(runtimes.len(), 2);
        assert_ne!(runtimes[0], runtimes[1]);
    }

    #[test]
    fn guide_and_engine_agree_on_known_unknown_and_unexpected_parents() {
        let table = Table::of(&rules::windows_family());
        assert!(table.unread.is_empty());
        assert!(names(&table).contains("svchost.exe"));
        let child = "svchost.exe";
        assert_eq!(check(&table, child, "services.exe").0, theme::TRAIL);
        assert_eq!(check(&table, child, "explorer.exe").0, theme::EMBER);
        assert_eq!(check(&table, child, child).0, theme::DIM);
        assert_eq!(check(&table, "site.exe", "unknown.exe").0, theme::DIM);
        let mut lab = Lab::default();
        for _ in 0..2 {
            builder::create(&mut lab, builder::Template::Expected(child.into(), expected(&table, child).unwrap().to_vec()), 1.);
        }
        assert_eq!(lab.rules[1].id, "SVCHOST-PARENT-2");
        let mut t = Timeline::default();
        for parent in ["services.exe", "msmpeng.exe", "", child, r"C:\Windows\Explorer.EXE"] {
            t.rows.push(data::Row { process: child.into(), parent: parent.into(), artifact: "evtx:4688".into(), ..Default::default() });
        }
        t.rows.push(data::Row { process: child.into(), parent: "explorer.exe".into(), artifact: "wer".into(), ..Default::default() });
        assert_eq!(rules::fire(&lab.rules[..1], &t, None), [Hit { row: 4, rule: 0 }]);
        assert!(rules::fire(&lab.rules, &t, Some(1)).is_empty());
    }

    #[test]
    fn editing_one_child_retains_other_relationships_comments_and_line_endings() {
        let src = "# records < names\r\n  Child.EXE < a.exe\r\nb > c\r\nd ! e";
        let result = revised(src, "child.exe", "A.exe,  B.exe").unwrap();
        assert_eq!(result, "# records < names\r\n  Child.EXE < A.exe, B.exe\r\nb > c\r\nd ! e");
        let table = Table::of(&result);
        assert_eq!(check(&table, "child.exe", "a.exe").0, theme::TRAIL);
        assert_eq!(check(&table, "c", "b").0, theme::TRAIL);
        assert_eq!(check(&table, "e", "d").0, theme::EMBER);
        assert_eq!(check(&table, "other", "b").0, theme::EMBER);
    }

    #[test]
    fn ambiguous_or_invalid_edits_do_not_replace_a_table() {
        for src in ["a, b < c", "A < x\na < y", "# a < x\nb < y", "a > x", "b ! a"] {
            assert!(revised(src, "a", "y").is_err());
        }
        for name in ["", "a,", "a,,b", r"C:\a.exe", "a\nb", "x < y", "!a", "x # y"] {
            assert!(revised("a < x", "a", name).is_err());
        }
    }
}
