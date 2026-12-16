//! What moves and glows: the sky over the mountain, the dust in the air, the scent that runs
//! along a trail, the light that sweeps a line. All of it is a function of the clock; nothing
//! is remembered between frames, and with motion off everything stands still where it is.

use egui::{pos2, vec2, Color32, Mesh, Painter, Pos2, Rect, Shape, Stroke};

use super::theme::{self, tint};

/// 0 to 1 and back, `period` seconds.
pub fn pulse(time: f64, period: f64) -> f32 {
    (0.5 - 0.5 * (time / period * std::f64::consts::TAU).cos()) as f32
}

/// A slow start and a slow end, 0 to 1.
pub fn ease(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

/// A number that is always the same for the same `i`, 0 to 1.
pub fn hash(i: u32) -> f32 {
    let mut x = i.wrapping_mul(0x9E37_79B9) ^ 0x85EB_CA6B;
    x ^= x >> 15;
    x = x.wrapping_mul(0x2C1B_3C6D);
    x ^= x >> 12;
    x = x.wrapping_mul(0x297A_2D39);
    x ^= x >> 15;
    (x & 0x00FF_FFFF) as f32 / 16_777_216.0
}

/// A rectangle filled with bands of colour from top to bottom: each stop is how far down
/// (0 to 1) and its colour.
pub fn vertical_bands(painter: &Painter, rect: Rect, stops: &[(f32, Color32)]) {
    let mut mesh = Mesh::default();
    for (t, c) in stops {
        let y = rect.top() + rect.height() * t;
        mesh.colored_vertex(pos2(rect.left(), y), *c);
        mesh.colored_vertex(pos2(rect.right(), y), *c);
    }
    for i in 0..stops.len().saturating_sub(1) as u32 {
        let a = i * 2;
        mesh.add_triangle(a, a + 1, a + 2);
        mesh.add_triangle(a + 1, a + 3, a + 2);
    }
    painter.add(Shape::mesh(mesh));
}

/// A rectangle that is `left` at one side and `right` at the other.
pub fn horizontal_gradient(painter: &Painter, rect: Rect, left: Color32, right: Color32) {
    let mut mesh = Mesh::default();
    mesh.colored_vertex(rect.left_top(), left);
    mesh.colored_vertex(rect.right_top(), right);
    mesh.colored_vertex(rect.left_bottom(), left);
    mesh.colored_vertex(rect.right_bottom(), right);
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(1, 3, 2);
    painter.add(Shape::mesh(mesh));
}

/// A soft disc of light: bright at the centre, nothing at the rim.
pub fn glow_disc(painter: &Painter, center: Pos2, radius: f32, color: Color32) {
    glow_ellipse(painter, center, radius, radius, color);
}

/// The same, an ellipse: mist, lying along the ground.
pub fn glow_ellipse(painter: &Painter, center: Pos2, rx: f32, ry: f32, color: Color32) {
    const N: u32 = 24;
    let mut mesh = Mesh::default();
    mesh.colored_vertex(center, color);
    for i in 0..=N {
        let a = i as f32 / N as f32 * std::f32::consts::TAU;
        mesh.colored_vertex(center + vec2(a.cos() * rx, a.sin() * ry), Color32::TRANSPARENT);
    }
    for i in 1..=N {
        mesh.add_triangle(0, i, i + 1);
    }
    painter.add(Shape::mesh(mesh));
}

/// A line of light that is nothing at its tail and `color` at its head.
pub fn streak(painter: &Painter, tail: Pos2, head: Pos2, width: f32, color: Color32) {
    let d = head - tail;
    let len = d.length();
    if len < 0.5 {
        return;
    }
    let n = vec2(-d.y, d.x) / len * (width * 0.5);
    let mut mesh = Mesh::default();
    mesh.colored_vertex(tail, Color32::TRANSPARENT);
    mesh.colored_vertex(head + n, color);
    mesh.colored_vertex(head - n, color);
    mesh.add_triangle(0, 1, 2);
    painter.add(Shape::mesh(mesh));
}

/// A halo behind a rectangle: what makes a node or a card stand out.
pub fn halo(painter: &Painter, rect: Rect, color: Color32, strength: f32) {
    let s = strength.clamp(0.0, 1.0);
    for (grow, a) in [(14.0, 0.05), (9.0, 0.09), (5.0, 0.15), (2.0, 0.24)] {
        painter.rect_filled(rect.expand(grow * (0.6 + 0.4 * s)), 5.0 + grow, tint(color, a * s));
    }
}

/// A small diamond: a row the hunt flagged.
pub fn diamond(painter: &Painter, c: Pos2, r: f32, color: Color32) {
    painter.add(Shape::convex_polygon(vec![c + vec2(0.0, -r), c + vec2(r, 0.0), c + vec2(0.0, r), c + vec2(-r, 0.0)], color, Stroke::NONE));
}

/// The outline of a ridge, left to right: peaks and saddles that are the same for the same
/// `seed`, between `base` (the foot, lower on screen) and `base - height`.
/// Which way a chevron points.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Way {
    Up,
    Down,
    Right,
}

/// A chevron: two strokes that meet at a point, `size` from its middle.
pub fn chevron(painter: &Painter, c: Pos2, size: f32, way: Way, stroke: egui::Stroke) {
    let (a, tip, b) = match way {
        Way::Down => (pos2(c.x - size, c.y - size * 0.5), pos2(c.x, c.y + size * 0.5), pos2(c.x + size, c.y - size * 0.5)),
        Way::Up => (pos2(c.x - size, c.y + size * 0.5), pos2(c.x, c.y - size * 0.5), pos2(c.x + size, c.y + size * 0.5)),
        Way::Right => (pos2(c.x - size * 0.5, c.y - size), pos2(c.x + size * 0.5, c.y), pos2(c.x - size * 0.5, c.y + size)),
    };
    painter.add(egui::Shape::line(vec![a, tip, b], stroke));
}

fn ridge(rect: Rect, seed: u32, base: f32, height: f32, peaks: u32) -> Vec<Pos2> {
    let mut pts = Vec::with_capacity(peaks as usize * 2 + 2);
    let step = rect.width() / peaks as f32;
    pts.push(pos2(rect.left(), base - height * (0.25 + 0.3 * hash(seed))));
    for i in 0..peaks {
        let x0 = rect.left() + step * i as f32;
        let peak_x = x0 + step * (0.3 + 0.3 * hash(seed + i * 7 + 1));
        let peak_y = base - height * (0.55 + 0.45 * hash(seed + i * 7 + 2));
        let saddle_x = x0 + step * (0.85 + 0.1 * hash(seed + i * 7 + 3));
        let saddle_y = base - height * (0.12 + 0.3 * hash(seed + i * 7 + 4));
        pts.push(pos2(peak_x, peak_y));
        pts.push(pos2(saddle_x, saddle_y));
    }
    pts.push(pos2(rect.right(), base - height * (0.3 + 0.3 * hash(seed + 99))));
    pts
}

/// A ridge filled down to the bottom of `rect`.
fn fill_ridge(painter: &Painter, rect: Rect, line: &[Pos2], top: Color32, bottom: Color32) {
    let mut mesh = Mesh::default();
    for p in line {
        mesh.colored_vertex(*p, top);
        mesh.colored_vertex(pos2(p.x, rect.bottom()), bottom);
    }
    for i in 0..line.len().saturating_sub(1) as u32 {
        let a = i * 2;
        mesh.add_triangle(a, a + 2, a + 1);
        mesh.add_triangle(a + 1, a + 2, a + 3);
    }
    painter.add(Shape::mesh(mesh));
}

/// The backdrop of the processes: nightfall on the mountain. The sky from night to the last
/// light on the horizon, its stars, three ridges with snow on the far one and mist between
/// them. When `alive` the stars twinkle, the mist drifts and a light crosses the sky now and
/// then.
pub fn backdrop(painter: &Painter, rect: Rect, time: f64, alive: bool) {
    let painter = painter.with_clip_rect(rect);
    vertical_bands(
        &painter,
        rect,
        &[
            (0.0, theme::INK_DEEP),
            (0.5, Color32::from_rgb(16, 32, 74)),
            (0.76, Color32::from_rgb(58, 36, 86)),
            (0.9, Color32::from_rgb(138, 63, 99)),
            (1.0, theme::EMBER),
        ],
    );
    // the stars, more of them towards the top
    let n = ((rect.width() * rect.height()) / 5200.0).clamp(60.0, 320.0) as u32;
    for i in 0..n {
        let x = rect.left() + hash(i * 3 + 1) * rect.width();
        let y = rect.top() + hash(i * 3 + 2).powf(1.7) * rect.height() * 0.72;
        let base = 0.35 + 0.65 * hash(i * 3 + 3);
        let a = if alive { base * (0.45 + 0.55 * pulse(time + hash(i) as f64 * 9.0, 2.4 + hash(i + 500) as f64 * 3.5)) } else { base * 0.8 };
        let r = if hash(i + 900) > 0.86 { 1.5 } else { 0.9 };
        painter.circle_filled(pos2(x, y), r, tint(theme::WOOL, a));
        if r > 1.0 && alive {
            glow_disc(&painter, pos2(x, y), 5.0, tint(theme::WOOL, a * 0.25));
        }
    }
    // a light that crosses the sky now and then
    if alive {
        let period = 11.0;
        let lap = (time / period).floor() as u32;
        let t = ((time % period) / 1.3) as f32;
        if t < 1.0 {
            let from = pos2(rect.left() + rect.width() * (0.55 + 0.4 * hash(lap + 31)), rect.top() + rect.height() * 0.06 * (1.0 + hash(lap + 32)));
            let dir = vec2(-rect.width() * 0.3, rect.height() * 0.38);
            let head = from + dir * ease(t);
            let fade = (1.0 - (t * 2.0 - 1.0).abs()).clamp(0.0, 1.0);
            streak(&painter, head - dir.normalized() * 110.0, head, 2.5, tint(theme::WOOL, fade));
            glow_disc(&painter, head, 7.0, tint(theme::WOOL, fade * 0.7));
        }
    }
    let h = rect.height();
    // the far ridge, with snow on its peaks
    let far = ridge(rect, 11, rect.bottom() - h * 0.1, h * 0.34, 7);
    fill_ridge(&painter, rect, &far, Color32::from_rgb(50, 40, 92), Color32::from_rgb(36, 32, 78));
    // the peaks are the odd points of the line
    for i in (1..far.len().saturating_sub(1)).step_by(2) {
        let (left, peak, right) = (far[i - 1], far[i], far[i + 1]);
        let l = peak + (left - peak) * 0.3;
        let r = peak + (right - peak) * 0.3;
        let mid = pos2((l.x + r.x) * 0.5 + 3.0, l.y.max(r.y) - (l.y.max(r.y) - peak.y) * 0.35);
        painter.add(Shape::convex_polygon(vec![peak, r, mid], tint(theme::WOOL, 0.55), Stroke::NONE));
        painter.add(Shape::convex_polygon(vec![peak, mid, l], tint(theme::WOOL, 0.8), Stroke::NONE));
    }
    // mist between the ridges
    let drift = if alive { (time * 0.02) as f32 } else { 0.0 };
    for i in 0..3u32 {
        let x = rect.left() + ((hash(i + 40) + drift * (0.6 + hash(i + 41))) % 1.3 - 0.15) * rect.width();
        glow_ellipse(&painter, pos2(x, rect.bottom() - h * (0.2 + 0.03 * i as f32)), rect.width() * 0.3, h * 0.07, tint(theme::WOOL, 0.1));
    }
    let mid = ridge(rect, 53, rect.bottom() - h * 0.03, h * 0.22, 9);
    fill_ridge(&painter, rect, &mid, Color32::from_rgb(24, 34, 76), Color32::from_rgb(16, 26, 60));
    let near = ridge(rect, 87, rect.bottom() + h * 0.02, h * 0.12, 6);
    fill_ridge(&painter, rect, &near, theme::INK, theme::INK);
}

/// Dust in the air: motes that rise, sway and go out, in the colours of the window. They are
/// a function of the clock and of their number alone.
pub fn dust(painter: &Painter, rect: Rect, time: f64, alive: bool, count: u32) {
    if !alive {
        return;
    }
    let painter = painter.with_clip_rect(rect);
    let tints = [theme::WOOL, theme::TRAIL, theme::BROOM, theme::WOOL];
    for i in 0..count {
        let life = 6.0 + 8.0 * hash(i * 5 + 1) as f64;
        let t = ((time + hash(i * 5 + 2) as f64 * life) % life / life) as f32;
        let x0 = rect.left() + hash(i * 5 + 3) * rect.width();
        let y0 = rect.top() + rect.height() * (0.35 + 0.65 * hash(i * 5 + 4));
        let sway = ((time * 0.7 + i as f64).sin() as f32) * 10.0;
        let p = pos2(x0 + sway, y0 - t * 130.0);
        let a = (1.0 - (t * 2.0 - 1.0).abs()).clamp(0.0, 1.0);
        let c = tints[(i % 4) as usize];
        glow_disc(&painter, p, 6.0, tint(c, a * 0.28));
        painter.circle_filled(p, 1.0 + hash(i * 5 + 5), tint(c, a * 0.95));
    }
}

/// The line between a process and one it started, as the lines of the logo run: level, a
/// step at 45 degrees, level again.
pub fn trail_points(from: Pos2, to: Pos2) -> Vec<Pos2> {
    let dy = to.y - from.y;
    if dy.abs() < 0.5 {
        return vec![from, to];
    }
    let gap = (to.x - from.x).max(1.0);
    let run = dy.abs().min((gap - 12.0).max(4.0));
    let xa = from.x + (gap - run) * 0.5;
    vec![from, pos2(xa, from.y), pos2(xa + run, to.y), to]
}

/// The point at `t` (0 to 1) of the way along a line of several segments.
pub fn along(points: &[Pos2], t: f32) -> Pos2 {
    let total: f32 = points.windows(2).map(|w| (w[1] - w[0]).length()).sum();
    let mut left = total * t.clamp(0.0, 1.0);
    for w in points.windows(2) {
        let len = (w[1] - w[0]).length();
        if left <= len && len > 0.0 {
            return w[0] + (w[1] - w[0]) * (left / len);
        }
        left -= len;
    }
    points.last().copied().unwrap_or_default()
}

/// The scent on a trail: sparks that run along it from its start to its end. `phase` sets
/// them off later the deeper the line is, so the scent runs from the first ancestor on.
pub fn scent(painter: &Painter, points: &[Pos2], time: f64, phase: f64, color: Color32) {
    for k in 0..3 {
        let t = (((time - phase) / 1.9 + k as f64 / 3.0).rem_euclid(1.0)) as f32;
        let p = along(points, t);
        let a = (1.0 - (t * 2.0 - 1.0).abs() * 0.75).clamp(0.0, 1.0);
        glow_disc(painter, p, 9.0, tint(color, 0.5 * a));
        painter.circle_filled(p, 2.4, tint(theme::WOOL, a));
    }
}

/// A light that runs along a rectangle, left to right, every `period` seconds, with dust in
/// its wake.
pub fn sweep(painter: &Painter, rect: Rect, time: f64, period: f64, color: Color32) {
    let painter = painter.with_clip_rect(rect);
    let t = ((time % period) / period) as f32;
    let x = rect.left() + t * (rect.width() + 160.0);
    let tail = Rect::from_min_max(pos2(x - 160.0, rect.top()), pos2(x, rect.bottom()));
    horizontal_gradient(&painter, tail, Color32::TRANSPARENT, tint(color, 0.2));
    painter.line_segment([pos2(x, rect.top()), pos2(x, rect.bottom())], Stroke::new(1.5, tint(theme::WOOL, 0.9)));
    for i in 0..10u32 {
        let back = hash(i + 7) * 150.0;
        let y = rect.top() + hash(i + 70) * rect.height();
        let a = (1.0 - back / 150.0) * (0.4 + 0.6 * pulse(time + i as f64, 0.9));
        painter.circle_filled(pos2(x - back, y), 1.2, tint(theme::WOOL, a));
    }
}

/// A border of dashes that walk around `rect`: where evidence is dropped.
pub fn marching_border(painter: &Painter, rect: Rect, time: f64, alive: bool, color: Color32) {
    let (dash, gap) = (14.0_f32, 9.0_f32);
    let step = dash + gap;
    let shift = if alive { ((time * 22.0) % step as f64) as f32 } else { 0.0 };
    let corners = [rect.left_top(), rect.right_top(), rect.right_bottom(), rect.left_bottom(), rect.left_top()];
    let mut walked = -shift;
    for side in corners.windows(2) {
        let (a, b) = (side[0], side[1]);
        let len = (b - a).length();
        let dir = (b - a) / len.max(1.0);
        // the dashes go on from where the side before left them
        let mut at = -((walked % step + step) % step);
        while at < len {
            let (from, to) = (at.max(0.0), (at + dash).min(len));
            if to > from {
                painter.line_segment([a + dir * from, a + dir * to], Stroke::new(1.6, color));
            }
            at += step;
        }
        walked += len;
    }
}

/// The icon of the window: the head of the hound on a dark plate, in lines thick enough for
/// the size a taskbar scales it to (`resources/caarea_icon.png`, drawn from the logo).
pub fn window_icon() -> egui::IconData {
    match image::load_from_memory(include_bytes!("../../resources/caarea_icon.png")) {
        Ok(img) => {
            let rgba = img.to_rgba8();
            let (width, height) = (rgba.width(), rgba.height());
            egui::IconData { rgba: rgba.into_raw(), width, height }
        }
        Err(_) => egui::IconData::default(),
    }
}

/// The logo for a dark window: the paper is taken away, the ink lines become wool and the
/// trail keeps its green. The hound stands in the upper `LOGO_HOUND` of the picture, the
/// name under it.
pub fn logo_image() -> egui::ColorImage {
    let Ok(img) = image::load_from_memory(include_bytes!("../../resources/caarea_logo.png")) else {
        return egui::ColorImage::filled([2, 2], Color32::TRANSPARENT);
    };
    let small = img.resize_exact(1168, 598, image::imageops::FilterType::Triangle).to_rgb8();
    let (w, h) = (small.width() as usize, small.height() as usize);
    let mut pixels = Vec::with_capacity(w * h);
    for p in small.pixels() {
        let [r, g, b] = p.0;
        let ink = ((245.0 - r.min(g).min(b) as f32) / 190.0).clamp(0.0, 1.0);
        let c = if g as i32 - r as i32 > 50 { theme::TRAIL } else { theme::WOOL };
        pixels.push(Color32::from_rgba_premultiplied((c.r() as f32 * ink) as u8, (c.g() as f32 * ink) as u8, (c.b() as f32 * ink) as u8, (255.0 * ink) as u8));
    }
    egui::ColorImage::new([w, h], pixels)
}

/// How much of the logo, from the top, is the hound on its trails.
pub const LOGO_HOUND: f32 = 0.775;
/// Width over height of the whole logo, and of the hound alone.
pub const LOGO_ASPECT: f32 = 1168.0 / 598.0;

/// The hound alone, with its lines made thick enough to be read small: the mark of the header.
/// Returns the picture and its width over its height.
pub fn logo_mark() -> (egui::ColorImage, f32) {
    let Ok(img) = image::load_from_memory(include_bytes!("../../resources/caarea_logo.png")) else {
        return (egui::ColorImage::filled([2, 2], Color32::TRANSPARENT), 1.0);
    };
    let (x0, y0, w, h) = (470u32, 50u32, 880u32, 540u32);
    let crop = img.crop_imm(x0, y0, w, h).to_rgb8();
    let (w, h) = (w as usize, h as usize);
    // how much ink each pixel holds, the lines apart from the trail
    let mut wool = vec![0f32; w * h];
    let mut green = vec![0f32; w * h];
    for (i, p) in crop.pixels().enumerate() {
        let [r, g, b] = p.0;
        let ink = ((245.0 - r.min(g).min(b) as f32) / 190.0).clamp(0.0, 1.0);
        if g as i32 - r as i32 > 50 {
            green[i] = ink;
        } else {
            wool[i] = ink;
        }
    }
    // thicker: each pixel takes the most ink within a few pixels, across and then down
    let spread = |src: &[f32], radius: usize| -> Vec<f32> {
        let mut across = vec![0f32; w * h];
        for y in 0..h {
            for x in 0..w {
                let (a, b) = (x.saturating_sub(radius), (x + radius).min(w - 1));
                across[y * w + x] = src[y * w + a..=y * w + b].iter().cloned().fold(0.0, f32::max);
            }
        }
        let mut down = vec![0f32; w * h];
        for y in 0..h {
            let (a, b) = (y.saturating_sub(radius), (y + radius).min(h - 1));
            for x in 0..w {
                down[y * w + x] = (a..=b).map(|yy| across[yy * w + x]).fold(0.0, f32::max);
            }
        }
        down
    };
    let (wool, green) = (spread(&wool, 5), spread(&green, 6));
    let mut rgba = image::RgbaImage::new(w as u32, h as u32);
    for (i, p) in rgba.pixels_mut().enumerate() {
        let (c, ink) = if green[i] >= wool[i] * 0.7 && green[i] > 0.0 { (theme::TRAIL, green[i]) } else { (theme::WOOL, wool[i]) };
        p.0 = [(c.r() as f32 * ink) as u8, (c.g() as f32 * ink) as u8, (c.b() as f32 * ink) as u8, (255.0 * ink) as u8];
    }
    let (sw, sh) = (293u32, 180u32);
    let small = image::imageops::resize(&rgba, sw, sh, image::imageops::FilterType::Triangle);
    let pixels = small.pixels().map(|p| Color32::from_rgba_premultiplied(p.0[0], p.0[1], p.0[2], p.0[3])).collect();
    (egui::ColorImage::new([sw as usize, sh as usize], pixels), sw as f32 / sh as f32)
}
