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
    /// Where the boxes of the processes were drawn in the last frame.
    #[cfg(test)]
    pub boxes: Vec<(Rect, usize)>,
    /// Where a `+ N more` box was drawn in the last frame.
    #[cfg(test)]
    pub more_at: Option<Pos2>,
}

impl State {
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
    if app.procs.starts_host != Some(host_ix) {
        app.procs.starts = starts_of(&app.t.hosts[host_ix], &app.t.rows);
        app.procs.starts_host = Some(host_ix);
    }
    if host_has && (app.procs.host != host_ix || app.procs.focus.is_none()) {
        let first = app.procs.starts.first().copied().unwrap_or(0);
        app.procs.set_focus(host_ix, first, app.time);
        app.procs.host = host_ix;
        if app.selected.is_none_or(|r| app.t.rows[r].host_ix as usize != host_ix) {
            actions.push(Action::Focus(host_ix, first));
        }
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

fn starts_panel(app: &mut App, ui: &mut egui::Ui, host_ix: usize, actions: &mut Vec<Action>) {
    egui::Panel::left("proc_starts").exact_size(250.0).resizable(false).show_separator_line(false).frame(egui::Frame::new().fill(theme::PANEL).inner_margin(egui::Margin { left: 14, right: 8, top: 12, bottom: 8 })).show(ui, |ui| {
        ui.colored_label(theme::FAINT, "WHERE TO START");
        let host = &app.t.hosts[host_ix];
        if host.guessed {
            ui.colored_label(theme::BROOM, "Tree guessed from names: this timeline has no process table (run caarea with --process-tree).");
        }
        let starts = &app.procs.starts;
        let rows = &app.t.rows;
        let focus = app.procs.focus;
        let full = ui.available_width();
        ui.spacing_mut().item_spacing.y = 0.0;
        egui::ScrollArea::vertical().id_salt("proc_starts_rows").auto_shrink([false, false]).show_rows(ui, 34.0, starts.len(), |ui, range| {
            for i in range {
                let p_ix = starts[i];
                let row = &rows[host.procs[p_ix].row];
                let (rect, resp) = ui.allocate_exact_size(vec2(full, 34.0), Sense::click());
                let p = ui.painter();
                let on = focus == Some(p_ix);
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
                clip.text(pos2(x, rect.top() + 11.0), Align2::LEFT_CENTER, short(row.name(), 26), theme::mono(12.5), c.unwrap_or(theme::WOOL));
                let sub = match row.score {
                    Some(s) if c.is_some() => format!("{} · score {}", data::clock(row.secs, true), s),
                    _ => format!("{} · started {} more", data::clock(row.secs, true), host.procs[p_ix].children.len()),
                };
                clip.text(pos2(rect.left() + 8.0, rect.top() + 25.0), Align2::LEFT_CENTER, sub, theme::sans(11.0), theme::DIM);
                if resp.clicked() {
                    actions.push(Action::Focus(host_ix, p_ix));
                }
            }
        });
    });
}

/// Where a box stands on screen.
fn box_rect(origin: Pos2, v: &Vis) -> Rect {
    Rect::from_min_size(origin + vec2(v.depth as f32 * COL, v.y * SLOT), NODE)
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
    let target = vec2(rect.width() * 0.5, rect.height() * 0.46) - focus_at + app.procs.pan;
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
        let edge = state_color(row);
        let alpha = if v.beside { 0.55 } else { 1.0 } * grown.max(0.15);
        if is_focus {
            fx::halo(&p, r, theme::TRAIL, if app.motion { 0.75 + 0.25 * fx::pulse(app.time, 2.2) } else { 0.85 });
        } else if &*row.hunt == "significant" {
            fx::halo(&p, r, theme::HEATHER, if app.motion { 0.25 + 0.6 * fx::pulse(app.time + i as f64 * 0.3, 1.8) } else { 0.5 });
        }
        p.rect_filled(r, 5.0, tint(if is_focus { theme::TRAIL_DEEP } else { theme::PANEL }, 0.94 * alpha));
        p.rect_stroke(r, 5.0, Stroke::new(if is_focus { 2.0 } else { 1.0 }, tint(if is_focus { theme::TRAIL } else { edge }, alpha)), egui::StrokeKind::Inside);
        let clip = p.with_clip_rect(r.shrink2(vec2(8.0, 0.0)).intersect(rect));
        clip.text(r.left_top() + vec2(10.0, 13.0), Align2::LEFT_CENTER, short(row.name(), 22), theme::mono(12.5), tint(theme::hunt_color(&row.hunt).unwrap_or(theme::WOOL), alpha));
        let sub = if row.pid > 0 { format!("PID {} · {}", row.pid, data::clock(row.secs, false)) } else { data::clock(row.secs, false) };
        clip.text(r.left_top() + vec2(10.0, 31.0), Align2::LEFT_CENTER, sub, theme::sans(11.0), tint(theme::DIM, alpha));
        if let (Some(c), Some(score)) = (theme::hunt_color(&row.hunt), row.score) {
            let g = clip.text(r.right_top() + vec2(-10.0, 31.0), Align2::RIGHT_CENTER, score.to_string(), theme::sans(11.0), c);
            fx::diamond(&clip, pos2(g.left() - 7.0, r.top() + 31.0), 3.5, c);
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
    p.text(rect.left_top() + vec2(16.0, 16.0), Align2::LEFT_CENTER, "THE TRAIL", theme::sans(11.0), theme::DIM);
    p.text(rect.left_top() + vec2(16.0, 34.0), Align2::LEFT_CENTER, chain.join("  >  "), theme::mono(13.0), theme::TRAIL);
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

/// The processes drawn in the tree, over time: one line each, from its start to its exit.
fn lifetimes(app: &mut App, ui: &mut egui::Ui, host_ix: usize, actions: &mut Vec<Action>) {
    const LABEL: f32 = 200.0;
    const LINE_H: f32 = 20.0;
    egui::Panel::bottom("proc_lifetimes").exact_size(212.0).resizable(false).show_separator_line(false).frame(egui::Frame::new().fill(theme::INK).inner_margin(egui::Margin { left: 16, right: 12, top: 8, bottom: 4 })).show(ui, |ui| {
        let host = &app.t.hosts[host_ix];
        let rows = &app.t.rows;
        let focus = app.procs.focus;
        let list: Vec<usize> = app.procs.vis.iter().filter_map(|v| v.proc_ix).collect();
        ui.horizontal(|ui| {
            ui.colored_label(theme::FAINT, "LIFETIMES · from start to exit, the processes of the tree above");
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
            let pr = &host.procs[p_ix];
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
        for k in 0..=4 {
            let f = k as f32 / 4.0;
            let s = from + (to - from) * f as f64;
            let align = if k == 0 { Align2::LEFT_CENTER } else if k == 4 { Align2::RIGHT_CENTER } else { Align2::CENTER_CENTER };
            p.text(pos2(lanes.left() + lanes.width() * f, axis_y), align, data::clock(s, k == 0), theme::mono(11.0), theme::DIM);
        }
        p.text(pos2(top.x + 6.0, axis_y), Align2::LEFT_CENTER, format!("UTC · {}", data::span(to - from)), theme::sans(11.0), theme::FAINT);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::data::Proc;

    fn host(parents: &[Option<usize>]) -> (Host, Vec<Row>) {
        let mut h = Host::default();
        let mut rows = Vec::new();
        for (i, p) in parents.iter().enumerate() {
            h.procs.push(Proc { row: i, parent: *p, parent_exited: false, children: Vec::new(), start: i as f64, end: None, ghost: None });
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
