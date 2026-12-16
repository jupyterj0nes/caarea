//! The story the hunt tells: the rows it flagged, gathered into chapters. Flagged rows of
//! one host that follow each other closely are one burst of activity, and a burst is what an
//! analyst reads first: when it began, how long it went on, what ran in it and which rule
//! spoke the most. The chapters stand in a strip over the tracks, in the order they happened,
//! with the time between one and the next said between them; a click keeps the span of time
//! of a chapter and opens its first row.

use egui::{pos2, vec2, Align2, Rect, Sense, Stroke};

use super::data::{self, Timeline};
use super::theme::{self, tint};
use super::{fx, short, Action, App};

/// Two flagged rows of a host further apart than this are two chapters, in seconds.
pub const GAP: f64 = 600.0;
/// The chapters the strip holds at most: past that, the heaviest are kept.
const MOST: usize = 60;

/// One burst of rows the hunt flagged on one host.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Chapter {
    /// The host, as an index into `Timeline::hosts`.
    pub host: u32,
    pub from: f64,
    pub to: f64,
    /// The flagged rows it gathers, and those of them that are significant.
    pub rows: u32,
    pub significant: u32,
    /// Its first row.
    pub first: usize,
    /// The names that ran the most in it, three at most, and how many other names there are.
    pub names: Vec<String>,
    pub more: u32,
    /// The rules that spoke the most in it, two at most.
    pub rules: Vec<String>,
}

impl Chapter {
    /// What a click on it does: its span of time kept, with some room around, and its first
    /// row opened.
    pub fn open(&self) -> [Action; 3] {
        let pad = ((self.to - self.from) * 0.15).max(30.0);
        [Action::Select(self.first), Action::ScrollTo(self.first), Action::Window(Some((self.from - pad, self.to + pad)))]
    }

    pub fn holds(&self, r: &data::Row) -> bool {
        r.host_ix == self.host && r.secs >= self.from && r.secs <= self.to
    }
}

/// The chapters of a table, or of one host of it, in the order they began.
#[derive(Debug, Clone, Default)]
pub struct Story {
    pub chapters: Vec<Chapter>,
    /// The lighter chapters left out, when there were more than the strip holds.
    pub left_out: usize,
}

/// The rules a `why` names: `rule PATH-SCRATCH (low): ...; rule OFFICE-SHELL ...`.
fn rules_of(why: &str) -> impl Iterator<Item = &str> {
    why.match_indices("rule ").filter(move |(at, _)| *at == 0 || !why.as_bytes()[at - 1].is_ascii_alphanumeric()).filter_map(move |(at, word)| {
        let name = why[at + word.len()..].split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_')).next().unwrap_or("");
        (name.len() > 1 && name.starts_with(|c: char| c.is_ascii_uppercase())).then_some(name)
    })
}

/// Counts `what` among the few things counted so far (the first sixty-four are told apart).
fn count<'a>(seen: &mut Vec<(&'a str, u32)>, what: &'a str) {
    if let Some(at) = seen.iter().position(|(s, _)| s.eq_ignore_ascii_case(what)) {
        seen[at].1 += 1;
    } else if seen.len() < 64 {
        seen.push((what, 1));
    }
}

fn chapter(t: &Timeline, rows: &[(u32, f64, usize)]) -> Chapter {
    let mut names: Vec<(&str, u32)> = Vec::new();
    let mut rules: Vec<(&str, u32)> = Vec::new();
    let mut significant = 0;
    for &(_, _, i) in rows {
        let r = &t.rows[i];
        if &*r.hunt == "significant" {
            significant += 1;
        }
        let name = r.name();
        if !name.is_empty() {
            count(&mut names, name);
        }
        for rule in rules_of(&r.why) {
            count(&mut rules, rule);
        }
    }
    // the most said first; among equals, the one said first
    names.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    rules.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    Chapter {
        host: rows[0].0,
        from: rows[0].1,
        to: rows[rows.len() - 1].1,
        rows: rows.len() as u32,
        significant,
        first: rows[0].2,
        more: names.len().saturating_sub(3) as u32,
        names: names.iter().take(3).map(|(s, _)| s.to_string()).collect(),
        rules: rules.iter().take(2).map(|(s, _)| s.to_string()).collect(),
    }
}

impl Story {
    /// The chapters of the rows the hunt flagged: of one host, or of every host. What else
    /// narrows the rows shown does not change them: the story is of the host, not of a search.
    pub fn of(t: &Timeline, host: Option<usize>) -> Story {
        let mut flagged: Vec<(u32, f64, usize)> = t.rows.iter().enumerate().filter(|(_, r)| r.secs.is_finite() && r.flagged() && host.is_none_or(|h| r.host_ix as usize == h)).map(|(i, r)| (r.host_ix, r.secs, i)).collect();
        flagged.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.total_cmp(&b.1)).then(a.2.cmp(&b.2)));
        let mut chapters = Vec::new();
        let mut i = 0;
        while i < flagged.len() {
            let mut j = i + 1;
            while j < flagged.len() && flagged[j].0 == flagged[i].0 && flagged[j].1 - flagged[j - 1].1 <= GAP {
                j += 1;
            }
            chapters.push(chapter(t, &flagged[i..j]));
            i = j;
        }
        let mut left_out = 0;
        if chapters.len() > MOST {
            left_out = chapters.len() - MOST;
            chapters.sort_by_key(|c| std::cmp::Reverse((c.significant > 0, c.rows)));
            chapters.truncate(MOST);
        }
        chapters.sort_by(|a, b| a.from.total_cmp(&b.from).then(a.host.cmp(&b.host)));
        Story { chapters, left_out }
    }

    /// The chapter the row selected is in.
    pub fn at(&self, r: Option<&data::Row>) -> Option<usize> {
        let r = r?;
        self.chapters.iter().position(|c| c.holds(r))
    }
}

/// The colour of a chapter: the one of the heaviest thing the hunt said in it.
pub fn hue(c: &Chapter) -> egui::Color32 {
    if c.significant > 0 {
        theme::HEATHER
    } else {
        theme::BROOM
    }
}

const CARD: egui::Vec2 = vec2(238.0, 62.0);
const LINK: f32 = 88.0;

/// The strip of chapters, over the tracks.
pub fn strip(app: &mut App, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
    if app.story.chapters.is_empty() {
        return;
    }
    let n = app.story.chapters.len();
    let now = app.story.at(app.selected.and_then(|i| app.t.rows.get(i)));
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        let (fold, resp) = ui.allocate_exact_size(vec2(14.0, 16.0), Sense::click());
        fx::chevron(ui.painter(), fold.center(), 3.5, if app.story_open { fx::Way::Down } else { fx::Way::Right }, Stroke::new(1.6, if resp.hovered() { theme::WOOL } else { theme::FAINT }));
        let title = ui.add(egui::Label::new(egui::RichText::new("THE STORY THE HUNT TELLS").font(theme::strong(11.5)).color(theme::WOOL).extra_letter_spacing(1.2)).sense(Sense::click()));
        if resp.clicked() || title.clicked() {
            app.story_open = !app.story_open;
        }
        let every = app.host.is_none() && app.t.hosts.len() > 1;
        ui.label(egui::RichText::new(format!("{} chapter{}{}", n, if n == 1 { "" } else { "s" }, if every { ", every host" } else { "" })).color(theme::DIM));
        ui.label(egui::RichText::new("flagged rows less than 10 minutes apart are one chapter").color(theme::FAINT));
        if app.story.left_out > 0 {
            ui.label(egui::RichText::new(format!("(the {} heaviest of {})", n, n + app.story.left_out)).color(theme::FAINT));
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if app.window.is_some() && ui.small_button("The whole story").on_hover_text("Back to the whole timeline: the span of time kept is let go").clicked() {
                actions.push(Action::Window(None));
            }
            if ui.available_width() > 330.0 {
                ui.label(egui::RichText::new("click a chapter: its span of time, and its first row  \u{b7}  C: the next").color(theme::FAINT).size(11.0));
            }
        });
    });
    if !app.story_open {
        ui.add_space(6.0);
        return;
    }
    ui.add_space(3.0);
    let every = app.host.is_none();
    let moved = app.story_at != now;
    app.story_at = now;
    #[cfg(test)]
    let mut drawn: Vec<egui::Pos2> = Vec::new();
    egui::ScrollArea::horizontal().id_salt("story").auto_shrink([false, true]).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            for (i, c) in app.story.chapters.iter().enumerate() {
                if i > 0 {
                    link(ui, &app.story.chapters[i - 1], c, app.time, app.motion);
                }
                let (rect, resp) = ui.allocate_exact_size(CARD, Sense::click());
                #[cfg(test)]
                drawn.push(rect.center());
                if moved && now == Some(i) {
                    resp.scroll_to_me(Some(egui::Align::Center));
                }
                if !ui.is_rect_visible(rect) {
                    continue;
                }
                let host = app.t.hosts.get(c.host as usize).map(|h| h.name.as_str()).unwrap_or("");
                card(ui.painter(), rect, i, c, if every { Some(host) } else { None }, now == Some(i), resp.hovered(), app.time, app.motion);
                if resp.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if resp.clicked() {
                    actions.extend(c.open());
                }
                resp.on_hover_ui(|ui| {
                    ui.set_max_width(420.0);
                    ui.label(egui::RichText::new(format!("Chapter {} of {}", i + 1, n)).font(theme::strong(13.5)).color(hue(c)));
                    let heavy = if c.significant > 0 { format!(", {} of them significant", c.significant) } else { String::new() };
                    ui.add(egui::Label::new(egui::RichText::new(format!("{} row{} the hunt flagged on {}{}, none more than 10 minutes from the next.", c.rows, if c.rows == 1 { "" } else { "s" }, host, heavy)).color(theme::WOOL)).wrap());
                    ui.colored_label(theme::DIM, format!("{}  to  {}  ({})", data::clock(c.from, true), data::clock(c.to, true), data::span(c.to - c.from)));
                    if !c.names.is_empty() {
                        let more = if c.more > 0 { format!(" and {} more", c.more) } else { String::new() };
                        ui.add(egui::Label::new(egui::RichText::new(format!("What ran the most: {}{}", c.names.join(", "), more)).color(theme::DIM)).wrap());
                    }
                    if !c.rules.is_empty() {
                        ui.add(egui::Label::new(egui::RichText::new(format!("The rules that spoke the most: {}", c.rules.join(", "))).color(theme::DIM)).wrap());
                    }
                    ui.colored_label(theme::FAINT, "click: keep its span of time and open its first row");
                });
            }
        });
    });
    #[cfg(test)]
    {
        app.story_cards = drawn;
    }
    ui.add_space(8.0);
}

/// What is between two chapters: the time that went by, on a line from one to the next.
fn link(ui: &mut egui::Ui, before: &Chapter, after: &Chapter, time: f64, motion: bool) {
    let (rect, _) = ui.allocate_exact_size(vec2(LINK, CARD.y), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let p = ui.painter();
    let y = rect.center().y + 7.0;
    let (a, b) = (pos2(rect.left() + 4.0, y), pos2(rect.right() - 4.0, y));
    p.line_segment([a, b], Stroke::new(1.0, theme::LINE));
    fx::chevron(p, pos2(b.x - 3.0, y), 3.0, fx::Way::Right, Stroke::new(1.2, theme::TRACE));
    if motion {
        // a spark going from one chapter to the next
        let f = ((time * 0.45 + before.from * 0.001).fract()) as f32;
        p.circle_filled(pos2(a.x + (b.x - a.x) * f, y), 1.6, tint(theme::TRAIL, 0.9 * (1.0 - (f - 0.5).abs() * 2.0)));
    }
    let gap = after.from - before.to;
    let said = if gap <= 0.0 { "meanwhile".to_string() } else { data::span(gap) };
    p.text(pos2(rect.center().x, y - 7.0), Align2::CENTER_BOTTOM, said, theme::mono(10.0), theme::DIM);
    if gap > 0.0 {
        p.text(pos2(rect.center().x, y + 5.0), Align2::CENTER_TOP, "later", theme::sans(9.5), theme::FAINT);
    }
}

#[allow(clippy::too_many_arguments)]
fn card(p: &egui::Painter, rect: Rect, i: usize, c: &Chapter, host: Option<&str>, now: bool, hot: bool, time: f64, motion: bool) {
    let hue = hue(c);
    if now {
        fx::halo(p, rect, theme::TRAIL, if motion { 0.6 + 0.3 * fx::pulse(time, 2.6) } else { 0.7 });
    }
    p.rect_filled(rect, 8.0, if now { theme::mix(theme::INK_DEEP, theme::TRAIL, 0.14) } else if hot { theme::CARD } else { theme::INK_DEEP });
    p.rect_stroke(rect, 8.0, Stroke::new(1.0, if now { theme::TRAIL } else if hot { tint(hue, 0.8) } else { theme::LINE_SOFT }), egui::StrokeKind::Inside);
    p.rect_filled(Rect::from_min_max(pos2(rect.left() + 1.0, rect.top() + 9.0), pos2(rect.left() + 4.0, rect.bottom() - 9.0)), 1.5, hue);
    // the number of the chapter, large: the strip is read by it, and so are the tracks
    p.text(pos2(rect.left() + 28.0, rect.center().y - 1.0), Align2::CENTER_CENTER, format!("{:02}", i + 1), theme::mono(21.0), tint(hue, if now || hot { 1.0 } else { 0.85 }));
    let x = rect.left() + 52.0;
    let room = ((rect.right() - 10.0 - x) / 6.95) as usize;
    let mut names = c.names.join(", ");
    if names.is_empty() {
        names = "rows without a name".to_string();
    }
    let more = if c.more > 0 { format!(" +{}", c.more) } else { String::new() };
    p.text(pos2(x, rect.top() + 15.0), Align2::LEFT_CENTER, format!("{}{}", short(&names, room.saturating_sub(more.len())), more), theme::mono(11.5), theme::WOOL);
    let when = data::clock(c.from, true);
    let lasted = if c.to - c.from < 1.0 { "one moment".to_string() } else { data::span(c.to - c.from) };
    p.text(pos2(x, rect.top() + 32.0), Align2::LEFT_CENTER, format!("{}  \u{b7}  {}", when.get(5..16).unwrap_or(&when), lasted), theme::mono(10.5), theme::DIM);
    fx::diamond(p, pos2(x + 4.0, rect.top() + 48.0), 3.0, hue);
    let mut tail = format!("{} flagged", c.rows);
    for more in host.into_iter().chain(c.rules.first().map(|s| s.as_str())) {
        tail.push_str("  \u{b7}  ");
        tail.push_str(more);
    }
    let room = ((rect.right() - 10.0 - (x + 13.0)) / 5.9) as usize;
    p.text(pos2(x + 13.0, rect.top() + 48.0), Align2::LEFT_CENTER, short(&tail, room), theme::sans(10.5), tint(hue, 0.95));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rules_of_a_row_are_read_from_what_the_hunt_said_of_it() {
        let said: Vec<&str> = rules_of("rule PATH-SCRATCH (low): x.exe ran from Temp [T1036]; rule OFFICE-SHELL (high): a ferrule here; lineage: a > b").collect();
        assert_eq!(said, ["PATH-SCRATCH", "OFFICE-SHELL"]);
        assert_eq!(rules_of("a rule of thumb, and no more").count(), 0);
    }
}
