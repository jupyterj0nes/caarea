//! CAAREA's running hound and the process lines in its mark. All effects are
//! paint only. A pointer press can open a row while the reveal is still playing.
use super::*;
use egui::{Painter, Pos2, Shape, TextureId};

// Keep the identity strip quiet enough to read the event markers below it.
pub fn trails(p: &Painter, rect: Rect, mark: (TextureId, f32), time: f64, energy: f32) {
    if rect.width() < 80. || rect.height() < 16. {
        return;
    }
    let p = &p.with_clip_rect(rect);
    let w = (rect.height() * mark.1 * 0.88).min(rect.width() * 0.8);
    let h = w / mark.1;
    let dog = Rect::from_center_size(rect.center(), vec2(w, h));
    let uv = Rect::from_min_max(Pos2::ZERO, pos2(1., 1.));
    fx::glow_ellipse(p, rect.center(), w, h * 0.64, tint(theme::TRAIL, 0.12 + energy * 0.22));
    let v = (time * 0.33).fract() as f32;
    for i in 0..65 {
        let x = rect.left() + rect.width() * (i as f32 + 0.5) / 65.;
        if x > dog.left() - 6. && x < dog.right() + 6. {
            continue;
        }
        let wave = 1. - ((i as f32 / 64. - v).abs() * 6.).min(1.);
        let y = rect.center().y;
        let size = if i % 4 == 0 { 5. } else { 2. };
        let dy = size + wave * wave * h * 0.17;
        p.line_segment([pos2(x, y - dy), pos2(x, y + dy)], Stroke::new(1.1, tint(theme::SNOW, 0.23 + wave * 0.65)));
    }
    p.image(mark.0, dog, uv, Color32::WHITE);
    let a = dog.left() + (v * 1.35 - 0.18) * w;
    p.with_clip_rect(Rect::from_center_size(pos2(a, dog.center().y), vec2(w * 0.11, h))).image(mark.0, dog, uv, tint(theme::SNOW, 0.66));
}

pub(super) fn launch(p: &Painter, rect: Rect, remaining: f32) {
    if remaining <= 0. {
        return;
    }
    let t = fx::ease(1. - remaining);
    let center = rect.right_top() + vec2(-83., 44.);
    let p = p.with_clip_rect(rect);
    for (n, c) in [theme::EMBER, theme::SNOW, theme::TRAIL].into_iter().enumerate() {
        let radius = t * rect.width() * 1.23 - n as f32 * 32.;
        if radius > 0. {
            p.circle_stroke(center, radius, Stroke::new(1.6, tint(c, 0.65 * remaining)));
        }
    }
}

// Collect once on the worker, including relationship hits late in a large result.
pub(super) fn pairs(hits: &[Hit], rules: &[Rule], t: &Timeline) -> Vec<(String, String)> {
    let mut list = Vec::new();
    for hit in hits {
        // Only a rule about parentage can connect the two names. A match on
        // a command string alone says nothing about who launched a process.
        if !rules[hit.rule].kin() {
            continue;
        }
        let r = &t.rows[hit.row];
        if !crate::hunt::tree::is_process_start(&r.artifact) {
            continue;
        }
        let pair = (crate::hunt::tree::file_name(&r.parent), r.name());
        if !pair.0.is_empty() && !pair.1.is_empty() && !list.contains(&pair) {
            list.push(pair);
        }
        if list.len() == 4 {
            break;
        }
    }
    list.into_iter().map(|(p, c)| (p.to_owned(), c.to_owned())).collect()
}

// The landscape is a result replay, never a progress estimate. A peak belongs
// to one actual matched row. No peaks are invented for an empty result.
fn peaks(f: &Fired) -> Vec<Hit> {
    let mut featured = Vec::new();
    for g in f.groups.iter().take(6) {
        let row = g.rows[0];
        if !featured.iter().any(|h: &Hit| h.row == row) {
            featured.push(Hit { row, rule: g.rule });
        }
    }
    featured.sort_by_key(|h| h.row);
    featured
}

pub(super) fn reveal(p: &Painter, area: Rect, app: &App, f: &Fired, remaining: f32) {
    if remaining <= 0. || area.height() < 180. || area.width() < 340. {
        return;
    }
    let t = 1. - remaining;
    let mut layer = p.with_clip_rect(area);
    layer.set_opacity(fx::ease(t * 10.) * fx::ease(remaining * 6.));
    let p = &layer;
    let (w, h) = (area.width(), area.height());
    let large = w >= 735. && h >= 295.;
    let pt = |x: f32, y: f32| area.min + vec2(w * x, h * y);
    let cyan = Color32::from_rgb(73, 228, 209);
    let frost = Color32::from_rgb(154, 209, 255);
    let edge = Color32::from_rgb(58, 103, 158);
    let ink = Color32::from_rgb(5, 13, 31);
    fx::vertical_bands(p, area, &[(0., ink), (0.52, Color32::from_rgb(12, 30, 58)), (1., ink)]);
    p.rect_stroke(area, 7., Stroke::new(1., tint(edge, 0.72)), egui::StrokeKind::Inside);
    let selected = peaks(f);
    let n = selected.len();
    let scan = fx::ease((t - 0.06) / 0.61);
    let tilt = 0.11 * (0.5 - t);
    let px = |x: f32, z: f32| 0.5 + (x - 0.5) * (0.77 + 0.23 * z) + tilt * (z - 0.5);
    let spots: Vec<_> = selected
        .iter()
        .enumerate()
        .map(|(i, hit)| {
            let x = 0.5 + ((i as f32 + 0.5) / n.max(1) as f32 - 0.5) * 0.90;
            let z = 0.46 + 0.21 * (i % 2) as f32;
            let hue = match f.rules[hit.rule].level {
                Level::High => theme::HEATHER,
                Level::Medium => theme::EMBER,
                Level::Low => theme::DUSK,
            };
            let growth = fx::ease((scan - x + 0.13) / 0.18);
            let rise = 0.24 + 0.14 * z;
            (x, z, hue, growth, rise)
        })
        .collect();
    let project = |x: f32, z: f32| {
        let wave = (10. * x + 7. * z - t * 5.).sin() * (17. * x - 4. * z + t * 3.).cos() * 0.021 + (z * 21. - t * 3. + x * 5.).sin() * 0.008;
        let mut y = 0.44 + z * 0.367 + wave;
        for &(cx, cz, _, growth, rise) in &spots {
            let r = ((x - cx) * 18.).powi(2) + ((z - cz) * 6.8).powi(2);
            y -= growth * rise * (-r).exp();
        }
        pt(px(x, z), y)
    };
    fx::glow_ellipse(p, pt(scan, 0.5), w * 0.25, h * 0.58, tint(cyan, 0.13));
    // Depth-sorted contour lines, lit by a travelling cross section.
    let nz = if large { 38 } else { 22 };
    let nx = if large { 104 } else { 60 };
    let mut prev = Vec::new();
    for j in 0..=nz {
        let z = j as f32 / nz as f32;
        let line: Vec<Pos2> = (0..=nx).map(|k| project(k as f32 / nx as f32, z)).collect();
        let base = theme::mix(edge, cyan, 0.1 + z * 0.54);
        if j > 0 {
            for i in (0..=nx).step_by(2) {
                p.line_segment([prev[i], line[i]], Stroke::new(0.7, tint(base, 0.26)));
            }
        }
        p.add(Shape::line(line.clone(), Stroke::new(if j % 5 == 0 { 1.15 } else { 0.75 }, tint(base, if j % 5 == 0 { 0.64 } else { 0.35 }))));
        for i in (j % 3..nx).step_by(6) {
            let f = i as f32 / nx as f32;
            let glow = (1. - (scan - f).abs() * 9.).max(0.);
            p.circle_filled(line[i], 0.85 + 1.5 * glow, tint(frost, 0.43 + 0.56 * glow));
        }
        prev = line;
    }
    if scan > 0. && scan < 1. {
        let scanline: Vec<_> = (0..=60).map(|k| project(scan, k as f32 / 60.)).collect();
        for (sz, alpha) in [(23., 0.06), (8., 0.16), (1.6, 0.94)] {
            p.add(Shape::line(scanline.clone(), Stroke::new(sz, tint(cyan, alpha))));
        }
    }
    for (i, &(x, z, col, growth, _)) in spots.iter().enumerate() {
        if growth < 0.015 {
            continue;
        }
        let top = project(x, z);
        let r = &app.t.rows[selected[i].row];
        let name = if r.name().is_empty() { &f.rules[selected[i].rule].id } else { r.name() };
        let radius = (30. + 21. * fx::pulse((t * 4. + i as f32) as f64, 1.12)) * growth;
        fx::glow_disc(p, top, radius, tint(col, 0.70));
        for j in 0..6 {
            let z0 = z + j as f32 * 0.018;
            let points = (-8..=8).map(|m| project(x + m as f32 * 0.005, z0)).collect();
            p.add(Shape::line(points, Stroke::new(1., tint(col, growth * (0.87 - 0.12 * j as f32)))));
        }
        let u = (t * 4.4 - x * 2.).rem_euclid(1.);
        p.circle_stroke(top, 6. + u * 22., Stroke::new(1.2, tint(col, growth * (1. - u))));
        fx::diamond(p, top, 7. * growth, col);
        fx::diamond(p, top, 3.8 * growth, theme::WOOL);
        if large && (n <= 4 || i % 2 == 0) {
            let span = (w * 0.82 / n as f32).min(214.);
            let center = pos2(top.x, area.top() + h * (0.193 + 0.045 * (i % 2) as f32));
            let card = Rect::from_center_size(center, vec2(span, 42.));
            p.line_segment([card.center_bottom(), top], Stroke::new(1., tint(col, 0.76 * growth)));
            p.rect_filled(card, 6., tint(ink, 0.96 * growth));
            p.rect_stroke(card, 6., Stroke::new(1., tint(col, growth * 0.78)), egui::StrokeKind::Inside);
            p.text(center - vec2(0., 8.), Align2::CENTER_CENTER, short(name, (span / 9.) as usize), theme::mono(15.), tint(theme::WOOL, growth));
            let clock = if r.secs.is_finite() { format!("{} UTC", data::clock(r.secs, false)) } else { "Unknown time".into() };
            p.text(center + vec2(0., 9.), Align2::CENTER_CENTER, clock, theme::mono(11.), tint(col, growth));
        }
    }
    let heading = if n == 0 {
        "NO RULE MATCHES"
    } else if n < f.rows.len() {
        "SELECTED MATCHES"
    } else {
        "RULE MATCHES"
    };
    p.text(pt(0.026, 0.069), Align2::LEFT_CENTER, heading, theme::strong(13.), cyan);
    if large {
        let detail = f
            .pairs
            .first()
            .map(|(a, b)| format!("{}  →  {}", short(a, 18), short(b, 18)))
            .unwrap_or_else(|| f.matched_sources.first().map(|s| short(s, 32)).unwrap_or_default());
        p.text(pt(0.5, 0.069), Align2::CENTER_CENTER, detail, theme::mono(14.), theme::WOOL);
        p.text(pt(0.971, 0.069), Align2::RIGHT_CENTER, format!("{} EVENTS CHECKED", thousands(f.scanned as u64)), theme::strong(12.), frost);
    }
    let matched = f.counts.iter().filter(|n| **n > 0).count();
    let label = if large {
        format!("{} matched events     /     {} rules matched     /     {} new patterns", f.rows.len(), matched, f.stats.new_count)
    } else {
        format!("{} matched   /   {} checked", f.rows.len(), f.scanned)
    };
    let label = if large && !f.scope.statistical() { format!("{} matched events     /     {} rules matched", f.rows.len(), matched) } else { label };
    p.text(pt(0.5, 0.908), Align2::CENTER_CENTER, label, theme::strong(if large { 18. } else { 14. }), theme::WOOL);
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_peak_represents_a_distinct_matching_event() {
        let mut f = Fired::default();
        assert!(peaks(&f).is_empty());
        for (i, r) in [5, 2, 2, 9].into_iter().enumerate() {
            f.groups.push(MatchGroup { rule: i, rows: vec![r], commands: 1 });
        }
        let shown = peaks(&f);
        assert_eq!(shown.iter().map(|h| h.row).collect::<Vec<_>>(), [2, 5, 9]);
        assert_eq!(shown[0].rule, 1);
    }

    #[test]
    fn the_reveal_uses_only_distinct_creator_pairs_from_matched_starts() {
        let mut lab = Lab::default();
        builder::create(&mut lab, builder::Template::Process, 1.);
        builder::create(&mut lab, builder::Template::Pair("explorer.exe".into(), "svchost.exe".into()), 1.);
        let mut t = Timeline::default();
        for (process, artifact) in [("powershell.exe", "evtx:4688"), ("svchost.exe", "wer"), ("svchost.exe", "evtx:4688"), ("svchost.exe", "evtx:4688")] {
            t.rows.push(data::Row { process: process.into(), parent: r"C:\Windows\explorer.exe".into(), artifact: artifact.into(), ..Default::default() });
        }
        let hits = rules::fire(&lab.rules, &t, None);
        assert!(hits.iter().any(|h| h.row == 0));
        let fired = Fired { rules: lab.rules, hits, ..Default::default() };
        assert_eq!(pairs(&fired.hits, &fired.rules, &t), [("explorer.exe".into(), "svchost.exe".into())]);
        let mut late = vec![fired.hits[0]; 700];
        late.extend_from_slice(&fired.hits);
        assert_eq!(pairs(&late, &fired.rules, &t).len(), 1);
        let mut earlier = fired;
        earlier.hits.retain(|h| h.row < 2);
        assert!(pairs(&earlier.hits, &earlier.rules, &t).is_empty());
    }
}
