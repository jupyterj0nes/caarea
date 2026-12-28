//! The processes view: the processes of one host as a trail to walk. The process in focus
//! stands in the middle with the line of those that led to it on its left and what it
//! started on its right; a click on any of them moves the focus there. Under the tree, the
//! same processes over time: when each started and, where the logs say so, when it ended.

use egui::{pos2, vec2, Align2, Color32, Pos2, Rect, Sense, Stroke, Vec2};

use super::data::{self, Host, Row, Timeline};
use super::theme::{self, tint};
use super::{fx, short, Action, App};

const NODE: Vec2 = vec2(164.0, 44.0);
const COL: f32 = 212.0;
const SLOT: f32 = 60.0;
/// Children of a process drawn before the rest become one "more" box.
const MAX_CHILDREN: usize = 9;
const MAX_SIBLINGS: usize = 5;
/// What `+ N more` opens up to, for the brothers and for what a process started.
const MAX_WIDE: usize = 60;
const DEPTH_BELOW: usize = 3;
const MAX_ANCESTORS: usize = 5;

/// A box of the tree as drawn.
#[derive(Debug, Clone)]
pub struct Vis {
    /// The process, or `None` for a box that stands for `more` processes not drawn, or for
    /// a creator no row starts (`ghost`).
    pub proc_ix: Option<usize>,
    /// The creator no row starts that this box stands for.
    pub ghost: Option<usize>,
    pub more: usize,
    pub depth: usize,
    /// Where it stands, in slots from the top.
    pub y: f32,
    pub parent: Option<usize>,
    /// On the line that leads to the process in focus (or the focus itself).
    pub on_trail: bool,
    /// A brother of the focus: drawn for the context, fainter.
    pub beside: bool,
}

#[derive(Debug, Default)]
pub struct State {
    pub host: usize,
    pub focus: Option<usize>,
    pub since: f64,
    pub vis: Vec<Vis>,
    /// Where to start on this host: what the hunt flagged, then the heads of the longest lines.
    pub starts: Vec<usize>,
    starts_host: Option<usize>,
    pub pan: Vec2,
    cam: Vec2,
    /// `+ N more` was clicked: the boxes it stood for are drawn, until the focus moves.
    pub wide: bool,
    laid_for: Option<(usize, usize, usize, bool)>,
    /// The list at the side is the sessions of the host, not what stands out.
    pub by_session: bool,
    /// The accounts of the host, each with its sessions.
    pub users: Vec<(String, Vec<usize>)>,
    /// The accounts whose sessions are in sight in the list.
    pub users_open: std::collections::HashSet<usize>,
    /// The sessions being looked at (of `Host::sessions`): none, one, or all those of an account.
    pub open: Vec<usize>,
    /// Their processes, in the order they started, and the same as a set.
    pub open_list: Vec<usize>,
    pub in_open: std::collections::HashSet<usize>,
    /// Where the lines of the list of sessions were drawn in the last frame.
    #[cfg(test)]
    pub session_lines: Vec<(Pos2, Item)>,
    /// Where the boxes of the processes were drawn in the last frame.
    #[cfg(test)]
    pub boxes: Vec<(Rect, usize)>,
    /// Where a `+ N more` box was drawn in the last frame.
    #[cfg(test)]
    pub more_at: Option<Pos2>,
}

impl State {
    /// Looks at these sessions of a host: their processes are the list at the side and are
    /// told apart in the tree.
    pub fn open_sessions(&mut self, host: &Host, sessions: Vec<usize>) {
        let mut list: Vec<usize> = sessions.iter().filter_map(|&s| host.sessions.get(s)).flat_map(|s| s.procs.iter().copied()).collect();
        list.sort_by(|&a, &b| host.procs[a].start.total_cmp(&host.procs[b].start).then(a.cmp(&b)));
        list.dedup();
        self.in_open = list.iter().copied().collect();
        self.open_list = list;
        self.open = sessions;
        self.by_session = true;
    }

    /// The lists at the side of a host: where to start, and its accounts with their
    /// sessions. Made once for a host; those of another host are let go.
    pub fn sessions_of(&mut self, host_ix: usize, host: &Host, rows: &[Row]) {
        if self.starts_host == Some(host_ix) {
            return;
        }
        self.starts = starts_of(host, rows);
        self.starts_host = Some(host_ix);
        self.close_sessions();
        self.users = users_of(host);
        self.users_open = self.users.iter().enumerate().filter(|(_, (_, sessions))| sessions.len() <= 6).map(|(u, _)| u).collect();
    }

    /// The lists at the side are made again the next time they are drawn.
    pub fn forget_lists(&mut self) {
        self.starts_host = None;
    }

    pub fn close_sessions(&mut self) {
        self.open.clear();
        self.open_list.clear();
        self.in_open.clear();
    }

    pub fn set_focus(&mut self, host: usize, proc_ix: usize, time: f64) {
        if self.host != host || self.focus != Some(proc_ix) {
            self.host = host;
            self.focus = Some(proc_ix);
            self.since = time;
            self.pan = Vec2::ZERO;
            self.wide = false;
        }
    }
}

/// The boxes to draw around a focus: the line above it, its brothers, and what it started.
pub fn layout(host: &Host, rows: &[Row], focus: usize) -> Vec<Vis> {
    layout_as(host, rows, focus, false)
}

/// [`layout`], with the boxes a `+ N more` stands for drawn too when `wide`.
pub fn layout_as(host: &Host, rows: &[Row], focus: usize, wide: bool) -> Vec<Vis> {
    let (max_children, max_siblings) = if wide { (MAX_WIDE, MAX_WIDE) } else { (MAX_CHILDREN, MAX_SIBLINGS) };
    let procs = &host.procs;
    let mut chain = Vec::new();
    let mut cur = focus;
    while chain.len() < MAX_ANCESTORS {
        match procs[cur].parent {
            Some(p) if p != focus && !chain.contains(&p) => {
                chain.push(p);
                cur = p;
            }
            _ => break,
        }
    }
    chain.reverse();
    let mut vis: Vec<Vis> = Vec::new();
    // the head of the line was started by a process no row starts: it stands first
    let head = chain.first().copied().unwrap_or(focus);
    let ghost = procs[head].ghost.filter(|_| procs[head].parent.is_none());
    if ghost.is_some() {
        vis.push(Vis { proc_ix: None, ghost, more: 0, depth: 0, y: 0.0, parent: None, on_trail: true, beside: false });
    }
    let base = vis.len();
    for (d, &a) in chain.iter().enumerate() {
        vis.push(Vis { proc_ix: Some(a), ghost: None, more: 0, depth: d + base, y: 0.0, parent: (d + base).checked_sub(1), on_trail: true, beside: false });
    }
    let focus_depth = chain.len() + base;
    let parent_vis = focus_depth.checked_sub(1);
    // the flagged first, then in the order they started
    let ordered = |list: &[usize]| {
        let mut v: Vec<usize> = list.to_vec();
        v.sort_by(|&a, &b| {
            let (ra, rb) = (&rows[procs[a].row], &rows[procs[b].row]);
            rb.flagged().cmp(&ra.flagged()).then(procs[a].start.total_cmp(&procs[b].start)).then(a.cmp(&b))
        });
        v
    };
    // the brothers of the focus in their order, the focus at its place among them: the ones
    // around it are drawn, so a step to the next brother moves along the row of them
    let family: Vec<usize> = match (procs[focus].parent, procs[focus].ghost) {
        (Some(p), _) => ordered(&procs[p].children),
        (None, Some(g)) => ordered(&host.ghosts[g].children),
        _ => vec![focus],
    };
    let at = family.iter().position(|&c| c == focus).unwrap_or(0);
    let last = (at.saturating_sub(max_siblings / 2) + max_siblings + 1).min(family.len());
    let first = last.saturating_sub(max_siblings + 1);
    let (before, after) = (&family[first..at], &family[(at + 1).min(last)..last]);
    let left_out = family.len() - (last - first);
    for &b in before {
        vis.push(Vis { proc_ix: Some(b), ghost: None, more: 0, depth: focus_depth, y: 0.0, parent: parent_vis, on_trail: false, beside: true });
    }
    let focus_vis = vis.len();
    vis.push(Vis { proc_ix: Some(focus), ghost: None, more: 0, depth: focus_depth, y: 0.0, parent: parent_vis, on_trail: true, beside: false });
    fn grow(vis: &mut Vec<Vis>, host: &Host, at: usize, left: usize, most: usize, ordered: &dyn Fn(&[usize]) -> Vec<usize>) {
        if left == 0 {
            return;
        }
        let Some(p) = vis[at].proc_ix else { return };
        let kids = ordered(&host.procs[p].children);
        let depth = vis[at].depth + 1;
        for &k in kids.iter().take(most) {
            vis.push(Vis { proc_ix: Some(k), ghost: None, more: 0, depth, y: 0.0, parent: Some(at), on_trail: false, beside: false });
            let ix = vis.len() - 1;
            // only what the focus itself started opens wide
            grow(vis, host, ix, left - 1, MAX_CHILDREN, ordered);
        }
        if kids.len() > most {
            vis.push(Vis { proc_ix: None, ghost: None, more: kids.len() - most, depth, y: 0.0, parent: Some(at), on_trail: false, beside: false });
        }
    }
    grow(&mut vis, host, focus_vis, DEPTH_BELOW, max_children, &ordered);
    for &b in after {
        vis.push(Vis { proc_ix: Some(b), ghost: None, more: 0, depth: focus_depth, y: 0.0, parent: parent_vis, on_trail: false, beside: true });
    }
    if left_out > 0 {
        vis.push(Vis { proc_ix: None, ghost: None, more: left_out, depth: focus_depth, y: 0.0, parent: parent_vis, on_trail: false, beside: true });
    }
    // a box with nothing under it takes the next slot; one with boxes under it stands at
    // the middle of them. The boxes were added parent first, so the pass runs backwards.
    let mut kids: Vec<Vec<usize>> = vec![Vec::new(); vis.len()];
    for (i, v) in vis.iter().enumerate() {
        if let Some(p) = v.parent {
            kids[p].push(i);
        }
    }
    fn place(i: usize, vis: &mut Vec<Vis>, kids: &[Vec<usize>], next: &mut f32) {
        if kids[i].is_empty() {
            vis[i].y = *next;
            *next += 1.0;
            return;
        }
        for &k in &kids[i] {
            place(k, vis, kids, next);
        }
        let (first, last) = (vis[kids[i][0]].y, vis[*kids[i].last().unwrap()].y);
        vis[i].y = (first + last) * 0.5;
    }
    let mut next = 0.0;
    for i in 0..vis.len() {
        if vis[i].parent.is_none() {
            place(i, &mut vis, &kids, &mut next);
        }
    }
    vis
}

/// Where to start on a host: the processes the hunt flagged, the highest score first, then
/// the heads of the lines with the most processes under them.
fn starts_of(host: &Host, rows: &[Row]) -> Vec<usize> {
    let mut flagged: Vec<usize> = (0..host.procs.len()).filter(|&p| rows[host.procs[p].row].flagged()).collect();
    flagged.sort_by(|&a, &b| {
        let (ra, rb) = (&rows[host.procs[a].row], &rows[host.procs[b].row]);
        rb.score.cmp(&ra.score).then(host.procs[a].start.total_cmp(&host.procs[b].start))
    });
    flagged.truncate(400);
    let mut heads: Vec<usize> = (0..host.procs.len()).filter(|&p| host.procs[p].parent.is_none() && !host.procs[p].children.is_empty()).collect();
    heads.sort_by(|&a, &b| host.procs[b].children.len().cmp(&host.procs[a].children.len()).then(a.cmp(&b)));
    heads.truncate(150);
    // a head the hunt flagged is already in the list: once is enough
    let mut seen: std::collections::HashSet<usize> = flagged.iter().copied().collect();
    flagged.extend(heads.into_iter().filter(|p| seen.insert(*p)));
    flagged
}

fn state_color(row: &Row) -> Color32 {
    theme::hunt_color(&row.hunt).unwrap_or(theme::TRACE)
}

pub fn show(app: &mut App, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
    let Some(host_ix) = app.process_host() else { return };
    let host_has = !app.t.hosts[host_ix].procs.is_empty();
    // what the view stands on: the starts of this host, a focus, and its boxes
    {
        let t = app.t.clone();
        app.procs.sessions_of(host_ix, &t.hosts[host_ix], &t.rows);
    }
    if host_has && (app.procs.host != host_ix || app.procs.focus.is_none()) {
        let first = app.procs.starts.first().copied().unwrap_or(0);
        app.procs.set_focus(host_ix, first, app.time);
        app.procs.host = host_ix;
        if app.selected.is_none_or(|r| app.t.rows[r].host_ix as usize != host_ix) {
            actions.push(Action::Focus(host_ix, first));
        }
    }
    if !host_has {
        // the boxes laid out for another host index into its processes, not into these
        app.procs.vis.clear();
        app.procs.laid_for = None;
    }
    if let Some(focus) = app.procs.focus.filter(|_| host_has) {
        let key = (host_ix, focus, app.t.hosts[host_ix].procs.len(), app.procs.wide);
        if app.procs.laid_for != Some(key) {
            app.procs.vis = layout_as(&app.t.hosts[host_ix], &app.t.rows, focus, app.procs.wide);
            app.procs.laid_for = Some(key);
        }
    }

    starts_panel(app, ui, host_ix, actions);
    lifetimes(app, ui, host_ix, actions);
    egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::INK)).show(ui, |ui| {
        let rect = ui.max_rect();
        let p = ui.painter().with_clip_rect(rect);
        fx::backdrop(&p, rect, app.time, app.motion);
        fx::dust(&p, rect, app.time, app.motion, 34);
        if !host_has {
            p.text(rect.center(), Align2::CENTER_CENTER, "This host has no row that starts a process (4688, Sysmon 1, auditd execve, pacct).", theme::sans(14.0), theme::WOOL);
            return;
        }
        tree(app, ui, rect, host_ix, actions);
    });
}

/// One line of the list of sessions: an account, or one of its sessions.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Item {
    /// The account at this place of `State::users`.
    User(usize),
    Session(usize),
}

/// The sessions of a host by the account they are of: the busiest account first, the
/// sessions Windows itself always has last.
fn users_of(host: &Host) -> Vec<(String, Vec<usize>)> {
    let mut users: Vec<(String, Vec<usize>)> = Vec::new();
    for (s, session) in host.sessions.iter().enumerate() {
        let name = if session.user.is_empty() { "(no account named)".to_string() } else { session.user.clone() };
        match users.iter_mut().find(|(u, _)| u.eq_ignore_ascii_case(&name)) {
            Some(u) => u.1.push(s),
            None => users.push((name, vec![s])),
        }
    }
    let weight = |sessions: &[usize]| (sessions.iter().all(|&s| host.sessions[s].well_known().is_some()), std::cmp::Reverse(sessions.iter().map(|&s| host.sessions[s].procs.len()).sum::<usize>()));
    users.sort_by(|a, b| weight(&a.1).cmp(&weight(&b.1)).then(a.0.cmp(&b.0)));
    users
}

/// A switch of two or three words: the one in use is lit. The one clicked.
fn switch(ui: &mut egui::Ui, words: &[&str], on: usize) -> Option<usize> {
    let full = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(vec2(full, 30.0), Sense::hover());
    ui.painter().rect_filled(rect, 8.0, theme::INK_DEEP);
    ui.painter().rect_stroke(rect, 8.0, Stroke::new(1.0, theme::LINE_SOFT), egui::StrokeKind::Inside);
    let w = (rect.width() - 6.0) / words.len() as f32;
    let mut clicked = None;
    for (i, word) in words.iter().enumerate() {
        let part = Rect::from_min_size(pos2(rect.left() + 3.0 + i as f32 * w, rect.top() + 3.0), vec2(w, rect.height() - 6.0));
        let resp = ui.interact(part, ui.scope_id().with(("switch", *word)), Sense::click());
        let p = ui.painter();
        if i == on {
            p.rect_filled(part, 6.0, theme::TRAIL_DEEP);
            p.rect_stroke(part, 6.0, Stroke::new(1.0, tint(theme::TRAIL, 0.7)), egui::StrokeKind::Inside);
        } else if resp.hovered() {
            p.rect_filled(part, 6.0, theme::CARD);
        }
        p.text(part.center(), Align2::CENTER_CENTER, *word, theme::strong(12.0), if i == on { theme::TRAIL } else if resp.hovered() { theme::WOOL } else { theme::DIM });
        if resp.clicked() {
            clicked = Some(i);
        }
    }
    clicked
}

/// One process of a list at the side: its name, when it started, what the hunt said.
fn proc_line(ui: &mut egui::Ui, row: &Row, sub: String, on: bool) -> bool {
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 34.0), Sense::click());
    let p = ui.painter();
    if on {
        p.rect_filled(rect, 4.0, theme::TRAIL_DEEP);
    } else if resp.hovered() {
        p.rect_filled(rect, 4.0, theme::CARD);
    }
    let c = theme::hunt_color(&row.hunt);
    let mut x = rect.left() + 8.0;
    if let Some(c) = c {
        fx::diamond(p, pos2(x + 4.0, rect.top() + 11.0), 4.0, c);
        x += 14.0;
    }
    let clip = p.with_clip_rect(rect.shrink2(vec2(4.0, 0.0)));
    clip.text(pos2(x, rect.top() + 11.0), Align2::LEFT_CENTER, short(row.name(), 28), theme::mono(12.5), c.unwrap_or(theme::WOOL));
    clip.text(pos2(rect.left() + 8.0, rect.top() + 25.0), Align2::LEFT_CENTER, sub, theme::sans(11.0), theme::DIM);
    resp.clicked()
}

/// When a session ran, as short as it can be said: the day once when it began and ended on it.
fn session_span(first: f64, last: f64) -> String {
    let (a, b) = (data::clock(first, true), data::clock(last, true));
    if a.len() < 19 || b.len() < 19 {
        return "no time".to_string();
    }
    if a[..10] == b[..10] {
        format!("{} {} to {}", &a[5..10], &a[11..16], &b[11..16])
    } else {
        format!("{} {} to {} {}", &a[5..10], &a[11..16], &b[5..10], &b[11..16])
    }
}

fn starts_panel(app: &mut App, ui: &mut egui::Ui, host_ix: usize, actions: &mut Vec<Action>) {
    egui::Panel::left("proc_starts").exact_size(286.0).resizable(false).show_separator_line(false).frame(egui::Frame::new().fill(theme::PANEL).inner_margin(egui::Margin { left: 14, right: 8, top: 12, bottom: 8 })).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(super::caption("WHERE TO START"));
            let focus = app.procs.focus.filter(|_| !app.t.hosts[host_ix].procs.is_empty());
            if ui.add_enabled(focus.is_some(), egui::Button::new(egui::RichText::new("Export GIF / MP4").color(theme::TRAIL)))
                .on_hover_text("Preview the selected process with its ancestors and direct children").clicked() {
                if let Some(scene) = focus.and_then(|i| super::presentation::Scene::from_focus(&app.t.hosts[host_ix], &app.t.rows, i)) {
                    app.presentation = Some(super::presentation::Preview::new(scene, app.time));
                }
            }
        });
        let t = app.t.clone();
        let host = &t.hosts[host_ix];
        let rows = &t.rows;
        if let Some(focus) = app.procs.focus.filter(|&p| p < host.procs.len()) {
            ui.menu_button("Open in agentc00pr", |ui| {
                let row = host.procs[focus].row;
                if ui.button("Focused process start").clicked() {
                    actions.push(Action::Agent(vec![row]));
                    ui.close();
                }
                let visible: Vec<_> = app.procs.vis.iter().filter_map(|v| v.proc_ix).map(|p| host.procs[p].row).collect();
                if visible.len() > 1 && ui.button(format!("Visible tree · {} starts", visible.len())).clicked() {
                    actions.push(Action::Agent(visible));
                    ui.close();
                }
                if !host.procs[focus].children.is_empty() && ui.button("Process and all descendants").clicked() {
                    let mut todo = vec![focus];
                    let mut seen = std::collections::BTreeSet::new();
                    while let Some(p) = todo.pop() {
                        if seen.insert(host.procs[p].row) { todo.extend(&host.procs[p].children); }
                    }
                    actions.push(Action::Agent(seen.into_iter().collect()));
                    ui.close();
                }
            });
        }
        if host.guessed {
            // why, and the commands that give the table: it cannot be worked out from the CSV
            let said = ui.colored_label(theme::BROOM, format!("[{}] Tree guessed from names: no process table is kept for this timeline, and the CSV cannot give one (it has no creator PID and no logon session). Point here for the commands that do.", crate::state::W_NO_TABLE));
            if let Some(how) = &t.how_to_table {
                said.on_hover_text(how.as_str());
            }
        }
        ui.add_space(2.0);
        let sessions_said = if host.sessions.is_empty() { "Sessions".to_string() } else { format!("Sessions \u{b7} {}", host.sessions.len()) };
        if let Some(i) = switch(ui, &["What stands out", &sessions_said], app.procs.by_session as usize) {
            app.procs.by_session = i == 1;
        }
        ui.add_space(6.0);
        let focus = app.procs.focus;
        if !app.procs.by_session {
            ui.spacing_mut().item_spacing.y = 0.0;
            let starts = app.procs.starts.clone();
            egui::ScrollArea::vertical().id_salt("proc_starts_rows").auto_shrink([false, false]).show_rows(ui, 34.0, starts.len(), |ui, range| {
                for i in range {
                    let p_ix = starts[i];
                    let row = &rows[host.procs[p_ix].row];
                    let sub = match row.score {
                        Some(s) if row.flagged() => format!("{} \u{b7} score {}", data::clock(row.secs, true), s),
                        _ => format!("{} \u{b7} started {} more", data::clock(row.secs, true), host.procs[p_ix].children.len()),
                    };
                    if proc_line(ui, row, sub, focus == Some(p_ix)) {
                        actions.push(Action::Focus(host_ix, p_ix));
                    }
                }
            });
            return;
        }
        if host.sessions.is_empty() {
            // why there is nothing here, and what brings it
            let why = if host.guessed {
                "Sessions come with the process table: read the evidence with --process-tree (the window always does)."
            } else if !host.sessions_known {
                "This timeline was read before caarea kept the logon session of each process. Read the evidence again (Evidence... in the header) and the sessions will be here."
            } else {
                "No process of this host names a logon session: Security 4688, Sysmon 1 and auditd do; Prefetch, registry and file traces do not."
            };
            ui.add(egui::Label::new(egui::RichText::new(why).color(theme::DIM)).wrap());
            return;
        }
        if app.procs.open.is_empty() {
            // every account, with its sessions under it
            ui.add(egui::Label::new(egui::RichText::new("One logon of one account is a session. Click an account for everything it ran, or one of its sessions.").font(theme::sans(11.5)).color(theme::FAINT)).wrap());
            ui.add_space(4.0);
            let mut items: Vec<Item> = Vec::new();
            for (u, (_, sessions)) in app.procs.users.iter().enumerate() {
                items.push(Item::User(u));
                if app.procs.users_open.contains(&u) {
                    items.extend(sessions.iter().map(|&s| Item::Session(s)));
                }
            }
            #[cfg(test)]
            let mut drawn: Vec<(Pos2, Item)> = Vec::new();
            ui.spacing_mut().item_spacing.y = 0.0;
            let mut open: Option<Vec<usize>> = None;
            let mut unfold: Option<usize> = None;
            egui::ScrollArea::vertical().id_salt("proc_sessions").auto_shrink([false, false]).show_rows(ui, 36.0, items.len(), |ui, range| {
                for i in range {
                    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 36.0), Sense::click());
                    let p = ui.painter().with_clip_rect(rect);
                    if resp.hovered() {
                        p.rect_filled(rect, 4.0, theme::CARD);
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                    #[cfg(test)]
                    drawn.push((pos2(rect.left() + 60.0, rect.center().y), items[i]));
                    match items[i] {
                        Item::User(u) => {
                            let (name, sessions) = &app.procs.users[u];
                            let unfolded = app.procs.users_open.contains(&u);
                            fx::chevron(&p, pos2(rect.left() + 9.0, rect.top() + 12.0), 3.5, if unfolded { fx::Way::Down } else { fx::Way::Right }, Stroke::new(1.6, theme::FAINT));
                            p.text(pos2(rect.left() + 22.0, rect.top() + 12.0), Align2::LEFT_CENTER, short(name, 30), theme::strong(12.5), theme::WOOL);
                            let procs: usize = sessions.iter().map(|&s| host.sessions[s].procs.len()).sum();
                            let flagged: usize = sessions.iter().map(|&s| host.sessions[s].flagged).sum();
                            let g = p.text(pos2(rect.left() + 22.0, rect.top() + 26.0), Align2::LEFT_CENTER, format!("{} session{} \u{b7} {} process{}", sessions.len(), if sessions.len() == 1 { "" } else { "s" }, super::rites::thousands(procs as u64), if procs == 1 { "" } else { "es" }), theme::sans(11.0), theme::DIM);
                            if flagged > 0 {
                                fx::diamond(&p, pos2(g.right() + 12.0, rect.top() + 26.0), 3.5, theme::BROOM);
                                p.text(pos2(g.right() + 19.0, rect.top() + 26.0), Align2::LEFT_CENTER, flagged.to_string(), theme::strong(11.0), theme::BROOM);
                            }
                            if resp.clicked() {
                                // the chevron unfolds; the name is everything the account ran
                                if resp.interact_pointer_pos().is_some_and(|q| q.x < rect.left() + 18.0) {
                                    unfold = Some(u);
                                } else {
                                    open = Some(sessions.clone());
                                }
                            }
                        }
                        Item::Session(s) => {
                            let session = &host.sessions[s];
                            let x = rect.left() + 22.0;
                            p.line_segment([pos2(rect.left() + 9.0, rect.top()), pos2(rect.left() + 9.0, rect.bottom())], Stroke::new(1.0, theme::LINE));
                            let g = p.text(pos2(x, rect.top() + 12.0), Align2::LEFT_CENTER, &session.id, theme::mono(12.0), theme::EMBER);
                            if let Some(known) = session.well_known() {
                                p.text(pos2(g.right() + 8.0, rect.top() + 12.0), Align2::LEFT_CENTER, known, theme::sans(11.0), theme::FAINT);
                            }
                            let g = p.text(pos2(x, rect.top() + 26.0), Align2::LEFT_CENTER, format!("{} \u{b7} {} process{}", session_span(session.first, session.last), super::rites::thousands(session.procs.len() as u64), if session.procs.len() == 1 { "" } else { "es" }), theme::sans(11.0), theme::DIM);
                            if session.flagged > 0 {
                                fx::diamond(&p, pos2(g.right() + 12.0, rect.top() + 26.0), 3.5, theme::BROOM);
                                p.text(pos2(g.right() + 19.0, rect.top() + 26.0), Align2::LEFT_CENTER, session.flagged.to_string(), theme::strong(11.0), theme::BROOM);
                            }
                            if resp.clicked() {
                                open = Some(vec![s]);
                            }
                        }
                    }
                }
            });
            #[cfg(test)]
            {
                app.procs.session_lines = drawn;
            }
            if let Some(u) = unfold {
                if !app.procs.users_open.remove(&u) {
                    app.procs.users_open.insert(u);
                }
            }
            if let Some(sessions) = open {
                actions.push(Action::Session(host_ix, sessions));
            }
            return;
        }
        // one session, or all those of an account: what it is, and what it ran in order
        let open = app.procs.open.clone();
        let back = ui.add(egui::Button::new(egui::RichText::new("\u{2039}  Every session").font(theme::strong(12.0)).color(theme::TRAIL)).frame(false)).on_hover_text("Back to the accounts and their sessions");
        if back.clicked() {
            app.procs.close_sessions();
            return;
        }
        let first = &host.sessions[open[0]];
        let user = if first.user.is_empty() { "(no account named)" } else { &first.user };
        ui.add(egui::Label::new(egui::RichText::new(user).font(theme::strong(15.0)).color(theme::WOOL)).wrap());
        let (from, to) = open.iter().map(|&s| &host.sessions[s]).fold((f64::INFINITY, f64::NEG_INFINITY), |(a, b), s| (a.min(s.first), b.max(s.last)));
        let procs = app.procs.open_list.len();
        let flagged: usize = open.iter().map(|&s| host.sessions[s].flagged).sum();
        let what = if open.len() == 1 { format!("session {}{}", first.id, first.well_known().map(|k| format!(", {}", k)).unwrap_or_default()) } else { format!("its {} sessions", open.len()) };
        ui.label(egui::RichText::new(what).font(theme::mono(11.5)).color(theme::EMBER));
        ui.add_space(2.0);
        let mut said = format!("{} process{} started, {}", super::rites::thousands(procs as u64), if procs == 1 { "" } else { "es" }, session_span(from, to));
        if to > from {
            said.push_str(&format!(" ({})", data::span(to - from)));
        }
        said.push('.');
        if flagged > 0 {
            said.push_str(&format!(" The hunt flagged {} of them.", flagged));
        }
        ui.add(egui::Label::new(egui::RichText::new(said).color(theme::DIM)).wrap());
        ui.add_space(2.0);
        ui.add(egui::Label::new(egui::RichText::new("In the tree its processes carry an amber dot; the rest fade.").font(theme::sans(11.5)).color(theme::FAINT)).wrap());
        ui.add_space(4.0);
        if procs > 0 && ui.button("Session starts → agentc00pr").clicked() {
            actions.push(Action::Agent(t.session_rows(host_ix, &open)));
        }
        if ui.button("Its rows in the timeline").on_hover_text("The timeline, narrowed to the rows that start the processes of this session").clicked() {
            actions.push(Action::Only(Some(data::Only { said: format!("{} of {}", if open.len() == 1 { format!("session {}", first.id) } else { format!("{} sessions", open.len()) }, user), rows: std::sync::Arc::new(t.session_rows(host_ix, &open)) })));
            actions.push(Action::Host(Some(host_ix)));
            actions.push(Action::View(super::View::Timeline));
        }
        ui.add_space(6.0);
        ui.label(super::caption("WHAT IT RAN, IN ORDER"));
        ui.spacing_mut().item_spacing.y = 0.0;
        let list = app.procs.open_list.clone();
        egui::ScrollArea::vertical().id_salt("proc_session_rows").auto_shrink([false, false]).show_rows(ui, 34.0, list.len(), |ui, range| {
            for i in range {
                let p_ix = list[i];
                let row = &rows[host.procs[p_ix].row];
                let sub = if row.pid > 0 { format!("{} \u{b7} PID {}", data::clock(row.secs, true), row.pid) } else { data::clock(row.secs, true) };
                if proc_line(ui, row, sub, focus == Some(p_ix)) {
                    actions.push(Action::Focus(host_ix, p_ix));
                }
            }
        });
    });
}

fn tree(app: &mut App, ui: &mut egui::Ui, rect: Rect, host_ix: usize, actions: &mut Vec<Action>) {
    let Some(focus) = app.procs.focus else { return };
    let t: &Timeline = &app.t;
    let host = &t.hosts[host_ix];
    let vis = &app.procs.vis;
    let Some(focus_vis) = vis.iter().position(|v| v.proc_ix == Some(focus) && v.on_trail) else { return };
    // the focus stands a third of the way in, at mid height; the view glides to it
    // (at the height of the middle of the row of its brothers, so the row is all in sight;
    // a row opened wide is longer than the view, and the focus is what is kept in it)
    let row = vis.iter().filter(|v| v.depth == vis[focus_vis].depth && (v.beside || v.on_trail));
    let (top, bottom) = row.fold((f32::MAX, f32::MIN), |(lo, hi), v| (lo.min(v.y), hi.max(v.y)));
    // (never so far from the focus that it leaves the view: what it started may be tall)
    let at = vis[focus_vis].y;
    let mid = if app.procs.wide { at } else { ((top + bottom) * 0.5).clamp(at - 2.5, at + 2.5) };
    let focus_at = vec2(vis[focus_vis].depth as f32 * COL, mid * SLOT) + NODE * 0.5;
    // A compact tree rooted at the selected process can use the space on
    // both sides. Fit the branches between the breadcrumb and the narrative
    // without reducing the type size. Larger trees keep their original pan.
    let max_depth = vis.iter().map(|v| v.depth).max().unwrap_or(0) as f32;
    let last_y = vis.iter().map(|v| v.y).fold(0., f32::max);
    let leaf = vis[focus_vis].depth as f32==max_depth && max_depth>0.;
    let node_w=if leaf {((rect.width()-26.-max_depth*22.)/(max_depth+1.)).clamp(116.,NODE.x)}else{NODE.x};
    let gap = ((rect.width() - node_w - 26.) / max_depth.max(1.)).clamp(node_w + 22., COL);
    let extent = max_depth * gap + node_w;
    let pitch = ((rect.height() - 101.) / (last_y + 1.)).min(SLOT);
    let fit = (vis[focus_vis].depth == 0 || leaf) && !app.procs.wide && extent + 24. <= rect.width() && pitch >= 28.;
    let compact = fit && pitch < 51.;
    let size = if fit { vec2(node_w, if compact {25.}else{NODE.y}) } else { NODE };
    let slot = if fit { pitch } else { SLOT };
    let column = if fit { gap } else { COL };
    let box_rect = |origin: Pos2, v: &Vis| Rect::from_min_size(origin + vec2(v.depth as f32 * column, v.y * slot), size);
    let target = if fit {
        vec2((rect.width() - extent) * 0.5, (rect.height() - last_y * slot - size.y) * 0.5 - 4.)
    } else {
        vec2(rect.width() * 0.5, rect.height() * 0.46) - focus_at
    } + app.procs.pan;
    let dt = ui.input(|i| i.stable_dt).min(0.1);
    if app.motion && app.time - app.procs.since > 0.02 {
        let k = (dt * 9.0).min(1.0);
        app.procs.cam += (target - app.procs.cam) * k;
    } else {
        app.procs.cam = target;
    }
    let origin = rect.min + app.procs.cam;
    let p = ui.painter().with_clip_rect(rect);

    // the ground the tree is dragged by
    let ground = ui.interact(rect, ui.scope_id().with("proc_ground"), Sense::click_and_drag());
    if ground.dragged() {
        app.procs.pan += ground.drag_delta();
        app.procs.cam += ground.drag_delta();
    }
    if ground.hovered() {
        let scroll = ui.input(|i| i.smooth_scroll_delta);
        app.procs.pan += scroll;
        app.procs.cam += scroll;
    }
    if ground.double_clicked() {
        app.procs.pan = Vec2::ZERO;
    }

    let grown = fx::ease(((app.time - app.procs.since) / 0.45) as f32);
    let vis = &app.procs.vis;
    // the lines first, under the boxes
    for v in vis.iter() {
        let Some(pv) = v.parent else { continue };
        let (a, b) = (box_rect(origin, &vis[pv]), box_rect(origin, v));
        if !rect.intersects(a.union(b)) {
            continue;
        }
        let pts = fx::trail_points(a.right_center(), b.left_center());
        let exited = v.proc_ix.is_some_and(|c| host.procs[c].parent_exited);
        let (color, width) = if v.on_trail {
            (theme::TRAIL, 2.5)
        } else if exited {
            (theme::BROOM, 1.5)
        } else if vis[pv].proc_ix == Some(focus) && !v.beside {
            (theme::mix(theme::TRACE, theme::TRAIL, 0.55), 1.8)
        } else {
            (theme::TRACE, 1.3)
        };
        let color = if v.beside { tint(color, 0.45) } else { color };
        if v.on_trail {
            p.add(egui::Shape::line(pts.clone(), Stroke::new(7.0, tint(theme::TRAIL, 0.16))));
        }
        p.add(egui::Shape::line(pts.clone(), Stroke::new(width, tint(color, grown.max(0.2)))));
        if app.motion && v.on_trail {
            fx::scent(&p, &pts, app.time, v.depth as f64 * 0.32, theme::TRAIL);
        }
    }
    // the boxes
    let pointer = ui.input(|i| i.pointer.hover_pos());
    let mut hovered: Option<usize> = None;
    let mut more_hovered = false;
    #[cfg(test)]
    let mut drawn: Vec<(Rect, usize)> = Vec::new();
    #[cfg(test)]
    let mut more_at: Option<Pos2> = None;
    for (i, v) in vis.iter().enumerate() {
        let r = box_rect(origin, v);
        if !rect.intersects(r.expand(20.0)) {
            continue;
        }
        if let Some(g) = v.ghost {
            // known by what the processes it started say of it: drawn, fainter, not to stand on
            let ghost = &host.ghosts[g];
            let hot = pointer.is_some_and(|q| r.contains(q) && rect.contains(q));
            p.rect_filled(r, 5.0, tint(theme::PANEL, 0.55));
            p.rect_stroke(r, 5.0, Stroke::new(1.0, tint(theme::TRAIL, 0.45)), egui::StrokeKind::Inside);
            let clip = p.with_clip_rect(r.shrink2(vec2(8.0, 0.0)).intersect(rect));
            clip.text(r.left_top() + vec2(10.0, 13.0), Align2::LEFT_CENTER, short(ghost.name(), 22), theme::mono(12.5), theme::DIM);
            let sub = if ghost.pid > 0 { format!("PID {} · no row of its own", ghost.pid) } else { "no row of its own".to_string() };
            clip.text(r.left_top() + vec2(10.0, 31.0), Align2::LEFT_CENTER, sub, theme::sans(11.0), theme::FAINT);
            if hot {
                ground.clone().on_hover_text_at_pointer(format!("{}\nNo row starts this process: it was running before the logs begin, or its start was not logged. It is known by the {} process(es) that name it as their creator.", ghost.image, ghost.children.len()));
            }
            continue;
        }
        let Some(p_ix) = v.proc_ix else {
            // the processes not drawn: a click draws them
            let small = r.shrink2(vec2(30.0, 8.0));
            // (the brothers of the focus and what the focus started open; the rest is opened
            // by standing on its process)
            let opens = !app.procs.wide && (v.beside || v.parent == Some(focus_vis));
            let hot = opens && pointer.is_some_and(|q| small.contains(q) && rect.contains(q));
            if hot {
                more_hovered = true;
            }
            p.rect_stroke(small, 5.0, Stroke::new(1.0, tint(if hot { theme::TRAIL } else { theme::TRACE }, 0.8)), egui::StrokeKind::Inside);
            p.text(r.center(), Align2::CENTER_CENTER, format!("+ {} more", v.more), theme::sans(12.0), if hot { theme::WOOL } else { theme::DIM });
            #[cfg(test)]
            {
                more_at = Some(small.center());
            }
            continue;
        };
        let row = &t.rows[host.procs[p_ix].row];
        #[cfg(test)]
        drawn.push((r, p_ix));
        let is_focus = p_ix == focus && v.on_trail;
        let hot = pointer.is_some_and(|q| r.contains(q) && rect.contains(q));
        if hot {
            hovered = Some(i);
        }
        let r = if hot { r.translate(vec2(0.0, -2.0)) } else { r };
        let rule=app.lab.strongest(host.procs[p_ix].row);
        let highlight=rule.map(|v|super::lab::level_color(v.level));
        let focus_color=highlight.unwrap_or(theme::TRAIL);
        let edge = highlight.unwrap_or_else(||state_color(row));
        // with a session open, what it ran is told apart from the rest
        let of_session = app.procs.in_open.contains(&p_ix);
        let apart = !app.procs.in_open.is_empty() && !of_session && !is_focus;
        let alpha = if v.beside { 0.55 } else { 1.0 } * grown.max(0.15) * if apart { 0.38 } else { 1.0 };
        if is_focus {
            fx::halo(&p, r, focus_color, if app.motion { 0.75 + 0.25 * fx::pulse(app.time, 2.2) } else { 0.85 });
        } else if &*row.hunt == "significant" {
            fx::halo(&p, r, theme::HEATHER, if app.motion { 0.25 + 0.6 * fx::pulse(app.time + i as f64 * 0.3, 1.8) } else { 0.5 });
        }
        p.rect_filled(r, 5.0, tint(if is_focus { theme::TRAIL_DEEP } else { theme::PANEL }, 0.94 * alpha));
        p.rect_stroke(r, 5.0, Stroke::new(if is_focus { 2.0 } else { 1.0 }, tint(if is_focus { focus_color } else { edge }, alpha)), egui::StrokeKind::Inside);
        let clip = p.with_clip_rect(r.shrink2(vec2(8.0, 0.0)).intersect(rect));
        if compact {
            let label = if row.pid > 0 { format!("{} · {}",short(row.name(),13),row.pid) } else { short(row.name(),20) };
            clip.text(r.left_center()+vec2(10.,0.),Align2::LEFT_CENTER,label,theme::mono(12.5),tint(theme::WOOL,alpha));
        } else {
            clip.text(r.left_top() + vec2(10.0, 13.0), Align2::LEFT_CENTER, short(row.name(), 22), theme::mono(12.5), tint(highlight.or_else(||theme::hunt_color(&row.hunt)).unwrap_or(theme::WOOL), alpha));
            let sub = if row.pid > 0 { format!("PID {} · {}", row.pid, data::clock(row.secs, false)) } else { data::clock(row.secs, false) };
            clip.text(r.left_top() + vec2(10.0, 31.0), Align2::LEFT_CENTER, sub, theme::sans(11.0), tint(theme::DIM, alpha));
            if let (Some(c), Some(score)) = (theme::hunt_color(&row.hunt), row.score) {
                let g = clip.text(r.right_top() + vec2(-10.0, 31.0), Align2::RIGHT_CENTER, score.to_string(), theme::sans(11.0), c);
                fx::diamond(&clip, pos2(g.left() - 7.0, r.top() + 31.0), 3.5, c);
            }
        }
        if let Some(rule)=rule.filter(|_|is_focus && last_y==0. && r.top()-rect.top()>70.) {
            let mid=r.center_top()-vec2(0.,15.);
            let badge=Rect::from_center_size(mid,vec2(r.width(),21.));
            p.rect_filled(badge,4.,focus_color);
            p.text(mid,Align2::CENTER_CENTER,short(&rule.id,(badge.width()/7.5) as usize),theme::mono(11.5),theme::INK_DEEP);
        }
        if of_session {
            p.circle_filled(r.right_top() + vec2(-10.0, 10.0), 3.2, theme::EMBER);
        }
        // how many it started that are not drawn
        let drawn_under = vis.iter().filter(|k| k.parent == Some(i)).count();
        let hidden = host.procs[p_ix].children.len().saturating_sub(drawn_under);
        if hidden > 0 && drawn_under == 0 {
            p.text(r.right_center() + vec2(8.0, 0.0), Align2::LEFT_CENTER, format!("+{}", hidden), theme::sans(11.0), theme::DIM);
        }
    }
    if let Some(i) = hovered {
        if let Some(p_ix) = vis[i].proc_ix {
            let row = &t.rows[host.procs[p_ix].row];
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            let tip = format!("{}\n{}", row.process, short(&row.cmd, 300));
            ground.clone().on_hover_text_at_pointer(tip);
            if ground.clicked() {
                actions.push(Action::Focus(host_ix, p_ix));
            }
        }
    }
    // the line that led here, in words
    let mut chain: Vec<&str> = t.ancestors(host_ix, focus, MAX_ANCESTORS).iter().rev().map(|&a| t.rows[host.procs[a].row].name()).collect();
    chain.push(t.rows[host.procs[focus].row].name());
    let above = t.ghost_above(host_ix, focus, MAX_ANCESTORS).map(|g| format!("({})", g.name()));
    if let Some(above) = &above {
        chain.insert(0, above);
    }
    p.text(rect.left_top() + vec2(16.0, 16.0), Align2::LEFT_CENTER, "THE TRAIL", theme::strong(10.0), theme::DIM);
    p.text(rect.left_top() + vec2(16.0, 34.0), Align2::LEFT_CENTER, chain.join("  >  "), theme::mono(13.0), theme::TRAIL);
    // and the process stood on, as a sentence: what the boxes and the lines say, read aloud
    let hit=app.lab.strongest(host.procs[focus].row);
    let summary=if let Some(rule)=hit {
        format!("{}   /   {}   ·   {}",rule.level.word().to_uppercase(),short(&rule.id,34),short(&rule.title,100))
    }else{in_words(t, host_ix, focus)};
    let said = p.layout(summary, theme::sans(12.5), theme::WOOL, (rect.width() - 44.0).clamp(120.0, 760.0));
    let place = Rect::from_min_size(pos2(rect.left() + 24.0, rect.bottom() - said.size().y - 14.0), said.size());
    p.rect_filled(place.expand2(vec2(8.0, 5.0)), 6.0, tint(theme::INK_DEEP, 0.78));
    p.rect_filled(Rect::from_min_max(place.left_top() + vec2(-8.0, -5.0), place.left_bottom() + vec2(-5.5, 5.0)), 1.0, hit.map_or(theme::TRAIL,|r|super::lab::level_color(r.level)));
    p.galley(place.min, said, theme::WOOL);
    if more_hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        ground.clone().on_hover_text_at_pointer("Draw the processes this box stands for");
        if ground.clicked() {
            app.procs.wide = true;
        }
    }
    #[cfg(test)]
    {
        app.procs.boxes = drawn;
        app.procs.more_at = more_at;
    }
    p.text(rect.right_top() + vec2(-16.0, 16.0), Align2::RIGHT_CENTER, "click a process to stand on it · drag to move · double click to come back", theme::sans(11.0), theme::DIM);
}

/// A process in words: who started it, when, as whom, how long it lived, what it started and
/// what the hunt said of it. What the tree draws, as a sentence to read.
pub fn in_words(t: &Timeline, host_ix: usize, p_ix: usize) -> String {
    let host = &t.hosts[host_ix];
    let me = &host.procs[p_ix];
    let row = &t.rows[me.row];
    let creator = match (me.parent, me.ghost.and_then(|g| host.ghosts.get(g))) {
        (Some(parent), _) => format!("{}{}", t.rows[host.procs[parent].row].name(), if me.parent_exited { ", which had already exited," } else { "" }),
        (None, Some(g)) => format!("{}, which has no row of its own,", g.name()),
        (None, None) => "a creator the logs do not name".to_string(),
    };
    let mut said = format!("{} was started at {} by {}", row.name(), data::clock(me.start, true), creator);
    if !row.user.trim().is_empty() {
        said.push_str(&format!(" as {}", row.user.trim()));
    }
    if let Some(s) = me.session.and_then(|s| host.sessions.get(s)) {
        said.push_str(&format!(" in logon session {}", s.id));
    }
    said.push_str(". ");
    said.push_str(&match me.end {
        Some(end) => format!("It lived {}", data::span((end - me.start).max(0.0))),
        None => "No exit of it is in the logs".to_string(),
    });
    match me.children.len() {
        0 => said.push_str(" and started nothing the logs show."),
        n => {
            let mut names: Vec<&str> = Vec::new();
            for &c in &me.children {
                let name = t.rows[host.procs[c].row].name();
                if !names.iter().any(|s| s.eq_ignore_ascii_case(name)) {
                    names.push(name);
                }
            }
            let more = if names.len() > 3 { format!(" and {} other names", names.len() - 3) } else { String::new() };
            said.push_str(&format!(" and started {} process{}: {}{}.", n, if n == 1 { "" } else { "es" }, names.iter().take(3).copied().collect::<Vec<_>>().join(", "), more));
        }
    }
    if row.flagged() {
        let score = row.score.map(|s| format!(", score {}", s)).unwrap_or_default();
        said.push_str(&format!(" The hunt flagged it ({}{}).", &*row.hunt, score));
    }
    said
}

/// The processes drawn in the tree, over time: one line each, from its start to its exit.
fn lifetimes(app: &mut App, ui: &mut egui::Ui, host_ix: usize, actions: &mut Vec<Action>) {
    const LABEL: f32 = 200.0;
    const LINE_H: f32 = 20.0;
    egui::Panel::bottom("proc_lifetimes").exact_size(212.0).resizable(false).show_separator_line(false).frame(egui::Frame::new().fill(theme::INK).inner_margin(egui::Margin { left: 16, right: 12, top: 8, bottom: 4 })).show(ui, |ui| {
        let host = &app.t.hosts[host_ix];
        let rows = &app.t.rows;
        let focus = app.procs.focus;
        let of_session = !app.procs.open_list.is_empty();
        let list: Vec<usize> = if of_session { app.procs.open_list.clone() } else { app.procs.vis.iter().filter_map(|v| v.proc_ix).collect() };
        // never an index left over from another host
        let list: Vec<usize> = list.into_iter().filter(|&p| p < host.procs.len()).collect();
        ui.horizontal(|ui| {
            ui.label(super::caption("LIFETIMES"));
            ui.colored_label(theme::FAINT, if of_session { "from start to exit, every process of the session" } else { "from start to exit, the processes of the tree above" });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.colored_label(theme::FAINT, "a line that fades has no exit in the logs");
            });
        });
        if list.is_empty() {
            return;
        }
        let mut from = f64::INFINITY;
        let mut to = f64::NEG_INFINITY;
        for &p_ix in &list {
            let Some(pr) = host.procs.get(p_ix) else { continue };
            if pr.start.is_finite() {
                from = from.min(pr.start);
                to = to.max(pr.end.unwrap_or(pr.start));
            }
        }
        if !from.is_finite() {
            return;
        }
        let pad = ((to - from) * 0.04).max(1.0);
        let (from, to) = (from - pad, to + pad * 3.0);
        let full = ui.available_width();
        let axis_h = 18.0;
        let area_h = ui.available_height() - axis_h;
        let lanes_x = |rect: Rect| (rect.left() + LABEL, rect.right());
        let top = ui.cursor().min;
        ui.spacing_mut().item_spacing.y = 0.0;
        egui::ScrollArea::vertical().id_salt("proc_lifetime_rows").auto_shrink([false, false]).max_height(area_h).show_rows(ui, LINE_H, list.len(), |ui, range| {
            for i in range {
                let p_ix = list[i];
                let pr = &host.procs[p_ix];
                let row = &rows[pr.row];
                let (rect, resp) = ui.allocate_exact_size(vec2(full, LINE_H), Sense::click());
                let p = ui.painter();
                let on = focus == Some(p_ix);
                if on || resp.hovered() {
                    p.rect_filled(rect, 3.0, if on { theme::TRAIL_DEEP } else { theme::PANEL });
                }
                let c = theme::hunt_color(&row.hunt);
                let label = if row.pid > 0 { format!("{} {}", short(row.name(), 20), row.pid) } else { short(row.name(), 26) };
                p.with_clip_rect(Rect::from_min_size(rect.min, vec2(LABEL - 8.0, LINE_H))).text(rect.left_center() + vec2(6.0, 0.0), Align2::LEFT_CENTER, label, theme::mono(12.0), c.unwrap_or(theme::WOOL));
                let (x0, x1) = lanes_x(rect);
                p.line_segment([pos2(x0, rect.bottom() - 0.5), pos2(x1, rect.bottom() - 0.5)], Stroke::new(1.0, theme::LINE_SOFT));
                if pr.start.is_finite() {
                    let x_of = |s: f64| x0 + ((s - from) / (to - from)) as f32 * (x1 - x0);
                    let color = c.unwrap_or(theme::TRACE);
                    let a = x_of(pr.start);
                    let bar = |b: f32| Rect::from_min_max(pos2(a, rect.center().y - 4.0), pos2(b.max(a + 3.0), rect.center().y + 4.0));
                    match pr.end {
                        Some(end) => {
                            let r = bar(x_of(end));
                            if &*row.hunt == "significant" {
                                fx::halo(p, r, theme::HEATHER, 0.5);
                            }
                            p.rect_filled(r, 2.0, color);
                            if on {
                                p.rect_stroke(r.expand(2.0), 3.0, Stroke::new(1.5, theme::TRAIL), egui::StrokeKind::Outside);
                            }
                        }
                        None => {
                            // no exit in the logs: the line fades instead of ending
                            let r = bar((a + 150.0).min(x1));
                            fx::horizontal_gradient(p, r, color, tint(color, 0.0));
                            p.rect_filled(Rect::from_min_size(r.min, vec2(3.0, r.height())), 1.0, if on { theme::TRAIL } else { color });
                        }
                    }
                }
                if resp.clicked() {
                    actions.push(Action::Focus(host_ix, p_ix));
                }
            }
        });
        // the light that replays the span, and the times under it
        let lanes = Rect::from_min_max(pos2(top.x + LABEL, top.y), pos2(top.x + full, top.y + area_h));
        let p = ui.painter();
        if app.motion {
            fx::sweep(p, lanes, app.time, 9.0, theme::TRAIL);
        }
        let axis_y = lanes.bottom() + axis_h * 0.5;
        let mut said_at: Vec<(f32, f32)> = Vec::new();
        // the first time (with its day) and the last are always said; the ones between only
        // where they have room, so that no two are written one over the other
        let mut taken = (f32::NEG_INFINITY, f32::INFINITY);
        for k in [0, 4, 2, 1, 3] {
            let f = k as f32 / 4.0;
            let s = from + (to - from) * f as f64;
            let g = p.layout_no_wrap(data::clock(s, k == 0), theme::mono(11.0), theme::DIM);
            let x = lanes.left() + lanes.width() * f;
            let left = match k {
                0 => x,
                4 => x - g.size().x,
                _ => x - g.size().x * 0.5,
            };
            let right = left + g.size().x;
            match k {
                0 => taken.0 = right,
                4 => {
                    if left < taken.0 + 10.0 {
                        continue;
                    }
                    taken.1 = left;
                }
                _ => {
                    if !axis_free(&said_at, left, right) || left < taken.0 + 10.0 || right > taken.1 - 10.0 {
                        continue;
                    }
                }
            }
            said_at.push((left, right));
            p.galley(pos2(left, axis_y - g.size().y * 0.5), g, theme::DIM);
        }
        p.text(pos2(top.x + 6.0, axis_y), Align2::LEFT_CENTER, format!("UTC · {}", data::span(to - from)), theme::sans(11.0), theme::FAINT);
    });
}

/// Whether a text from `left` to `right` stands clear of the ones already written.
fn axis_free(said: &[(f32, f32)], left: f32, right: f32) -> bool {
    said.iter().all(|&(a, b)| right + 10.0 <= a || left >= b + 10.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::data::Proc;

    fn host(parents: &[Option<usize>]) -> (Host, Vec<Row>) {
        let mut h = Host::default();
        let mut rows = Vec::new();
        for (i, p) in parents.iter().enumerate() {
            h.procs.push(Proc { row: i, parent: *p, parent_exited: false, children: Vec::new(), start: i as f64, end: None, ghost: None, session: None });
            rows.push(Row { process: format!("p{}.exe", i).into(), ..Default::default() });
        }
        for (i, p) in parents.iter().enumerate() {
            if let Some(p) = p {
                h.procs[*p].children.push(i);
            }
        }
        (h, rows)
    }

    #[test]
    fn the_focus_stands_between_its_line_its_brothers_and_what_it_started() {
        // 0 > 1 > 2 (focus) > 3, 4 ; 1 also started 5
        let (h, rows) = host(&[None, Some(0), Some(1), Some(2), Some(2), Some(1)]);
        let vis = layout(&h, &rows, 2);
        let at = |p: usize| vis.iter().find(|v| v.proc_ix == Some(p)).unwrap();
        assert_eq!((at(0).depth, at(1).depth, at(2).depth, at(3).depth), (0, 1, 2, 3));
        assert!(at(0).on_trail && at(1).on_trail && at(2).on_trail && !at(3).on_trail);
        assert!(at(5).beside && at(5).depth == 2);
        // two boxes never stand on the same place
        for (i, a) in vis.iter().enumerate() {
            for b in &vis[i + 1..] {
                assert!(a.depth != b.depth || (a.y - b.y).abs() >= 0.99, "{:?} over {:?}", a, b);
            }
        }
        // a parent stands at the middle of what it started
        assert_eq!(at(2).y, (at(3).y + at(4).y) / 2.0);
    }

    #[test]
    fn a_creator_no_row_starts_stands_at_the_head_with_the_others_it_started() {
        // a creator with no row started 0 and 2; 0 started 1
        let (mut h, rows) = host(&[None, Some(0), None]);
        h.ghosts.push(data::Ghost { image: "C:\\x\\powershell.exe".into(), pid: 8344, children: vec![0, 2] });
        h.procs[0].ghost = Some(0);
        h.procs[2].ghost = Some(0);
        let vis = layout(&h, &rows, 0);
        // the creator first, then the focus and its brother under it, then what the focus started
        assert_eq!((vis[0].ghost, vis[0].proc_ix, vis[0].depth, vis[0].parent), (Some(0), None, 0, None));
        let at = |p: usize| vis.iter().find(|v| v.proc_ix == Some(p)).unwrap();
        assert_eq!((at(0).depth, at(0).parent, at(0).on_trail), (1, Some(0), true));
        assert_eq!((at(2).depth, at(2).parent, at(2).beside), (1, Some(0), true));
        assert_eq!(at(1).depth, 2);
        // from the process down the line, the creator still heads it
        let vis = layout(&h, &rows, 1);
        assert_eq!(vis.iter().map(|v| (v.ghost, v.proc_ix, v.depth)).collect::<Vec<_>>(), vec![(Some(0), None, 0), (None, Some(0), 1), (None, Some(1), 2)]);
        // a process with a row for its creator has no such box
        let (h, rows) = host(&[None, Some(0)]);
        assert!(layout(&h, &rows, 1).iter().all(|v| v.ghost.is_none()));
    }

    #[test]
    fn a_step_to_the_next_brother_moves_along_the_row_of_them() {
        // one process started twenty
        let mut parents = vec![None];
        parents.extend(std::iter::repeat(Some(0)).take(20));
        let (h, rows) = host(&parents);
        let beside = |focus: usize, wide: bool| -> (Vec<usize>, usize) {
            let vis = layout_as(&h, &rows, focus, wide);
            (vis.iter().filter(|v| v.depth == 1).filter_map(|v| v.proc_ix).collect(), vis.iter().filter(|v| v.depth == 1 && v.proc_ix.is_none()).map(|v| v.more).sum())
        };
        // the first: itself and the five after it; in the middle: two before, three after
        assert_eq!(beside(1, false), (vec![1, 2, 3, 4, 5, 6], 14));
        assert_eq!(beside(10, false), (vec![8, 9, 10, 11, 12, 13], 14));
        assert_eq!(beside(11, false), (vec![9, 10, 11, 12, 13, 14], 14));
        // the last: the five before it
        assert_eq!(beside(20, false), (vec![15, 16, 17, 18, 19, 20], 14));
        // opened wide, all of them, in their order
        assert_eq!(beside(10, true), ((1..=20).collect(), 0));
    }

    #[test]
    fn many_children_become_a_box_that_says_how_many() {
        let mut parents = vec![None];
        parents.extend(std::iter::repeat(Some(0)).take(MAX_CHILDREN + 4));
        let (h, rows) = host(&parents);
        let vis = layout(&h, &rows, 0);
        assert_eq!(vis.iter().filter(|v| v.proc_ix.is_some()).count(), 1 + MAX_CHILDREN);
        assert_eq!(vis.iter().find(|v| v.proc_ix.is_none()).map(|v| v.more), Some(4));
        let starts = starts_of(&h, &rows);
        assert_eq!(starts, vec![0], "the head of the only line");
    }

    #[test]
    fn where_to_start_names_a_process_once() {
        // 0 > 1, 2 ; 3 > 4 ; 0 and 4 flagged: 0 is both flagged and the head of a line
        let (h, mut rows) = host(&[None, Some(0), Some(0), None, Some(3)]);
        rows[0].hunt = "significant".into();
        rows[0].score = Some(80);
        rows[4].hunt = "candidate".into();
        rows[4].score = Some(30);
        let starts = starts_of(&h, &rows);
        assert_eq!(starts, vec![0, 4, 3], "the flagged by score, then the heads not yet named");
    }
}
