//! Fixed framing. The moving lights follow recorded links. The large
//! clock and speed readout always refer to the current evidence interval.
use super::*;
use egui::{pos2, Color32, TextureHandle};
use theme::*;

fn brand(p: &Painter, logo: Option<&Logo>) -> (TextureHandle, f32) {
    let key = egui::Id::unique("process-movie-logo").with(logo.is_some());
    let id = logo.map_or(0, |l| l.id);
    if let Some((_, texture, ratio)) = p.ctx().data(|d| d.get_temp::<(u64, TextureHandle, f32)>(key)).filter(|entry| entry.0 == id) {
        return (texture, ratio);
    }
    let (image, ratio) = if let Some(l) = logo {
        (l.image.clone(), l.image.width() as f32 / l.image.height() as f32)
    } else {
        let (image, ratio) = fx::logo_mark();
        (std::sync::Arc::new(image), ratio)
    };
    let texture = p.ctx().load_texture("movie-logo", image, egui::TextureOptions::LINEAR);
    p.ctx().data_mut(|d| d.insert_temp(key, (id, texture.clone(), ratio)));
    (texture, ratio)
}

impl Scene {
    pub fn paint_story(&self, p: &Painter, area: Rect, t: f32, s: &Story) {
        if s.cues.len() == self.names.len() {
            self.draw(p, area, t, s, &Schedule::build(self, s));
        }
    }

    pub(super) fn draw(&self, p: &Painter, area: Rect, t: f32, s: &Story, plan: &Schedule) {
        let p = &p.with_clip_rect(area.intersect(p.clip_rect()));
        let t = t.clamp(0., plan.end);
        let k = area.width() / 1280.;
        let at = |x, y| area.min + vec2(x, y) * k;
        let rect = |x, y, w, h| Rect::from_min_size(at(x, y), vec2(w, h) * k);
        let text = |x, y, anchor, label: &str, size, c| {
            p.text(at(x, y), anchor, label, strong(size * k), c);
        };
        let fit = |x: f32, y: f32, w: f32, label: &str, size: f32, c| {
            if label.is_empty() || w <= 1. {
                return;
            }
            let mut font = strong(size * k);
            let measure = p.layout_no_wrap(label.to_string(), font.clone(), c).size().x;
            font.size *= ((w * k) / measure.max(1.)).clamp(0.65, 1.);
            let mut value = label.to_owned();
            let mut cut = label.chars().count();
            while cut > 2 && p.layout_no_wrap(value.clone(), font.clone(), c).size().x > w * k {
                cut -= 1;
                value = short(label, cut);
            }
            p.with_clip_rect(rect(x, y - 30., w, 60.)).text(at(x, y), A::LEFT_CENTER, value, font, c);
        };
        let accent = s.accent;
        let bright = mix(accent, WOOL, 0.28);
        let now = plan.at(self, t);
        let n = self.names.len();
        let uv = Rect::from_min_max(Pos2::ZERO, pos2(1., 1.));
        let image = |logo: Option<&Logo>, x: f32, y: f32, w: f32, h: f32, alpha: f32| {
            let (handle, ratio) = brand(p, logo);
            let w = w.min(h * ratio);
            let bounds = Rect::from_center_size(at(x, y), vec2(w, w / ratio) * k);
            p.image(handle.id(), bounds, uv, tint(Color32::WHITE, alpha.clamp(0., 1.)));
        };
        let base = Color32::from_rgb(6, 13, 28);
        p.rect_filled(area, 0., base);
        if s.glow {
            fx::glow_ellipse(p, at(207., 378.), 495. * k, 365. * k, tint(accent, 0.105));
            fx::glow_ellipse(p, at(1067., 318.), 615. * k, 355. * k, tint(DUSK, 0.065));
        }
        let title_time = plan.intro - t;
        if title_time > 0. {
            let a = fx::ease(t / 0.4) * fx::ease(title_time / 0.4);
            let logo = s.logo.as_ref();
            if logo.is_some() || s.mark {
                image(logo, 640., 213., 310., 128., a * logo.map_or(1., |l| l.opacity));
            }
            let w = 346. * a;
            p.line_segment([at(640. - w, 310.), at(640. + w, 310.)], Stroke::new(1.7 * k, tint(accent, a)));
            for (value, y, size, color) in [(&s.title, 388., 49., WOOL), (&s.subtitle, 456., 23., bright), (&s.footer, 603., 17., DIM)] {
                let width = p.layout_no_wrap(value.to_owned(), strong(size * k), color).size().x.max(1.);
                text(640., y, A::CENTER_CENTER, value, size * (1140. * k / width).min(1.), tint(color, a));
            }
            return;
        }
        let mut x = 42.;
        if s.mark {
            image(None, 87., 55., 96., 57., 1.);
            x = 151.;
        }
        if let Some(l) = &s.logo {
            match l.position {
                Position::Header => {
                    image(Some(l), x + l.width / 2., 54., l.width, 69. * l.width / 210., l.opacity);
                    x += l.width + 24.;
                }
                Position::Watermark => image(Some(l), 640., 373., l.width * 3.5, 340. * l.width / 210., l.opacity * 0.26),
                _ => {}
            }
        }
        if x > 42. {
            p.line_segment([at(x - 10., 29.), at(x - 10., 80.)], Stroke::new(k, LINE));
            x += 13.;
        }
        let has_clock = plan.timed && s.clock != Clock::Hidden;
        let right = if has_clock {
            825.
        } else if s.speed_badge {
            1052.
        } else {
            1240.
        };
        let subtitle = if self.inferred {
            "INFERRED LINKS"
        } else if !plan.timed {
            "SEQUENCE ONLY"
        } else {
            &s.subtitle
        };
        fit(x, if subtitle.is_empty() { 55. } else { 67. }, right - x - 16., &s.title, 32., WOOL);
        fit(x, 30., right - x - 16., subtitle, 15., bright);
        if has_clock {
            let (time, label) = story::clock(self.first.unwrap(), now.elapsed.unwrap_or(0.), s.clock, s.milliseconds);
            let right = if s.speed_badge { 1067. } else { 1237. };
            text(right, 30., A::RIGHT_CENTER, &label, 15., DIM);
            let size = 36f32.min(357. / time.len() as f32);
            p.text(at(right, 68.), A::RIGHT_CENTER, time, mono(size * k), WOOL);
        }
        if s.speed_badge {
            let complete = now.count == n;
            let (label, value) = match now.rate {
                Some(rate) => (
                    if rate < 0.999 {
                        "SLOW MOTION"
                    } else if rate > 1.001 {
                        "FAST FORWARD"
                    } else {
                        "REAL TIME"
                    },
                    story::speed(rate),
                ),
                None if complete => ("REVIEW", "END".into()),
                None if !plan.timed => ("SEQUENCE", format!("{:02} / {n:02}", now.count)),
                None => ("CLOCK", "HOLD".into()),
            };
            let b = rect(1092., 19., 150., 70.);
            p.rect_filled(b, 10. * k, mix(INK, accent, 0.17));
            p.rect_stroke(b, 10. * k, Stroke::new(k, tint(accent, 0.7)), egui::StrokeKind::Inside);
            text(1167., 37., A::CENTER_CENTER, label, 13., bright);
            text(1167., 66., A::CENTER_CENTER, &value, 29f32.min(205. / value.len() as f32), WOOL);
        }
        for y in [107., 597.] {
            p.line_segment([at(39., y), at(1241., y)], Stroke::new(k, LINE));
        }
        let mut slots = vec![0usize; n];
        for i in (0..n).rev() {
            slots[i] = slots[i].max(1);
            if let Some(j) = self.parents[i] {
                slots[j] += slots[i];
            }
        }
        let mut top = vec![0; n];
        let mut used = vec![0; n];
        for i in 1..n {
            let parent = self.parents[i].unwrap();
            top[i] = top[parent] + used[parent];
            used[parent] += slots[i];
        }
        let cols = 1 + self.depth.iter().copied().max().unwrap_or(0);
        let pitch = (434. / slots[0] as f32).min(118.);
        let dx = (958. / (cols - 1).max(1) as f32).min(356.);
        let card = (dx * 0.78).min(226.);
        let height = (pitch - 8.).min(83.);
        let center = |col: usize| 640. + (col as f32 - (cols - 1) as f32 * 0.5) * dx;
        let xy = |i: usize| (center(self.depth[i]), 367. + (top[i] as f32 + (slots[i] as f32 - slots[0] as f32) * 0.5) * pitch);
        let hue = |i: usize| {
            if s.cues[i].alert {
                HEATHER
            } else if i == self.focus || s.cues[i].emphasize {
                EMBER
            } else if i < self.focus {
                DIM
            } else {
                [accent, SNOW, DUSK][(self.depth[i] - self.focus - 1) % 3]
            }
        };
        let active = plan.steps[now.count.saturating_sub(1)].node;
        let label_for = |i: usize| {
            if s.names && !self.names[i].is_empty() {
                return self.label(i, true);
            }
            let index = plan.steps.iter().position(|v| v.node == i).unwrap();
            format!("Process {:02}", index + 1)
        };
        let next = plan.steps.get(now.count);
        let moving = next.filter(|step| t >= step.begin);
        for col in 0..cols {
            let label = match col.cmp(&self.focus) {
                std::cmp::Ordering::Less => {
                    if col + 1 == self.focus {
                        "PARENT".into()
                    } else {
                        "ANCESTOR".into()
                    }
                }
                std::cmp::Ordering::Equal => "SELECTED PROCESS".into(),
                _ => format!("GENERATION  {:02}", col - self.focus),
            };
            text(center(col), 130., A::CENTER_CENTER, &label, if cols > 5 { 11. } else { 13. }, if col == self.focus { EMBER } else { DIM });
            for row in 0..44 {
                p.circle_filled(at(center(col), 151. + row as f32 * 10.), k, LINE_SOFT);
            }
        }
        // A path is lit only while its event is arriving. The hold at the
        // end restores the whole graph to equal brightness for reading.
        let mut path = vec![false; n];
        let mut cursor = Some(moving.map_or(active, |step| step.node));
        while let Some(i) = cursor {
            path[i] = true;
            cursor = self.parents[i];
        }
        let intensity = |i| if !s.spotlight || now.count == n || path[i] || i == active { 1. } else { 0.67 };
        if s.glow {
            if let Some(step) = moving {
                let (x, y) = xy(step.node);
                let short = fx::ease((now.fraction - 0.60) * 2.5);
                fx::glow_ellipse(p, at(x, y), card * k, height * 1.35 * k, tint(hue(step.node), 0.17 * short));
            }
        }
        for step in &plan.steps {
            let i = step.node;
            let Some(j) = self.parents[i] else {
                continue;
            };
            if t < step.begin {
                continue;
            }
            let (x0, y0) = xy(j);
            let (x1, y1) = xy(i);
            let l = x0 + card * 0.5;
            let r = x1 - card * 0.5;
            let points: Vec<_> = (0..=48)
                .map(|a| {
                    let v = a as f32 / 48.;
                    at(l + (r - l) * (v + 0.078 * (v * std::f32::consts::TAU).sin()), y0 + (y1 - y0) * fx::ease(v))
                })
                .collect();
            let drawing = t < step.arrival;
            let progress = if drawing { now.fraction } else { 1. };
            if progress <= 0. {
                continue;
            }
            let color = hue(i);
            let count = (progress * 48.).ceil() as usize;
            for (w, a) in [(10., 0.055), (4., 0.13), (1.6, 0.83)] {
                if s.glow || w < 2. {
                    p.add(egui::Shape::line(points[..=count].to_vec(), Stroke::new(w * k, tint(color, a * intensity(i)))));
                }
            }
            if s.glow {
                let v = if drawing { progress } else { ((t - step.arrival) * 0.46).fract() };
                let head = fx::along(&points, v);
                let tail = fx::along(&points, (v - 0.13).max(0.));
                let power = if drawing { 1. } else { 0.46 * intensity(i) };
                fx::glow_disc(p, head, 19. * k, tint(color, 0.66 * power));
                fx::streak(p, tail, head, 3. * k, tint(color, power));
                p.circle_filled(head, if drawing { 3.8 * k } else { 2.1 * k }, tint(WOOL, power));
            }
        }
        for (index, step) in plan.steps.iter().take(now.count).enumerate() {
            let i = step.node;
            let age = t - step.arrival;
            let a = intensity(i);
            let (x, y) = xy(i);
            let c = hue(i);
            let flash = (1. - age / 0.82).max(0.);
            let bounds = Rect::from_center_size(at(x, y), vec2(card, height) * k);
            if s.glow {
                fx::halo(p, bounds, c, a * (0.14 + flash * 0.78));
                if age < 0.58 && i != 0 {
                    let u = fx::ease(age / 0.58);
                    p.circle_stroke(bounds.left_center(), (3. + 26. * u) * k, Stroke::new(2. * k, tint(c, 1. - u)));
                }
            }
            let live = active == i && now.count < n;
            p.rect_filled(bounds, 9. * k, mix(PANEL, c, 0.045 + flash * 0.15));
            p.rect_stroke(bounds, 9. * k, Stroke::new(k * if live { 2.4 } else { 1.35 }, tint(c, a * 0.84)), egui::StrokeKind::Inside);
            if slots[0] == 1 && has_clock && s.show_offsets {
                let (clock, _) = story::clock(self.first.unwrap(), self.elapsed[i].unwrap(), s.clock, s.milliseconds);
                let dim = if s.cues[i].alert { HEATHER } else { DIM };
                p.line_segment([at(x, y + height * 0.5 + 3.), at(x, y + height * 0.5 + 29.)], Stroke::new(k, tint(dim, 0.64)));
                fx::diamond(p, at(x, y + height * 0.5 + 30.), 3. * k, dim);
                p.text(at(x, y + height * 0.5 + 51.), A::CENTER_CENTER, clock, mono((card * 0.092).min(17.) * k), dim);
            }
            if s.cues[i].alert {
                if pitch - height >= 26. || slots[0] == 1 {
                    let cy = y - height * 0.5 - 15.;
                    let tag = Rect::from_center_size(at(x, cy), vec2(card.min(115.), 22.) * k);
                    p.rect_filled(tag, 4. * k, HEATHER);
                    text(x, cy, A::CENTER_CENTER, "!   ALERT", 14., INK_DEEP);
                } else {
                    p.circle_filled(bounds.right_center(), 7. * k, HEATHER);
                    text(x + card * 0.5, y, A::CENTER_CENTER, "!", 11., INK_DEEP);
                }
            }
            let badge = at(x - card * 0.5 + 16., y - height * 0.22);
            fx::diamond(p, badge, 4.2 * k, tint(c, a));
            text(x - card * 0.5 + 26., y - height * 0.22, A::LEFT_CENTER, &format!("{:02}", index + 1), 12., tint(c, a));
            if s.show_offsets && plan.timed {
                let dt = self.elapsed[i].unwrap();
                let offset = if dt < 10000. { format!("+{dt:.3} s") } else { format!("+{:.1} h", dt / 3600.) };
                text(x + card * 0.5 - 11., y - height * 0.22, A::RIGHT_CENTER, &offset, if card < 145. { 10. } else { 13. }, tint(c, a));
            }
            let label = label_for(i);
            let size = ((card - 19.) / (label.chars().count().max(1) as f32 * 0.63)).clamp(10., 21.);
            p.with_clip_rect(bounds.shrink(4. * k)).text(at(x, y + height * 0.17), A::CENTER_CENTER, label, mono(size * k), tint(WOOL, a));
        }
        let mut tail = 1238.;
        if let Some(l) = s.logo.as_ref().filter(|l| l.position == Position::Footer) {
            image(Some(l), tail - l.width / 2., 642., l.width, 65. * l.width / 210., l.opacity);
            tail -= l.width + 26.;
        }
        if s.counter {
            text(tail, 627., A::RIGHT_CENTER, &format!("{:02}   /   {:02}", now.count, n), 24., WOOL);
            text(tail, 655., A::RIGHT_CENTER, "PROCESSES", 13., DIM);
            tail -= 154.;
        }
        let provenance = if self.inferred { "Inferred links" } else { "Process table" };
        let legend = if self.omitted == 0 { provenance.to_string() } else { format!("{provenance}   /   {} links outside view", self.omitted) };
        let credits = if s.footer.is_empty() { legend } else { format!("{}     ·     {legend}", s.footer) };
        if s.captions {
            let cue = &s.cues[active];
            let line = if !cue.caption.is_empty() {
                cue.caption.clone()
            } else if let Some(j) = self.parents[active] {
                format!("{}   →   {}", label_for(j), label_for(active))
            } else {
                label_for(active)
            };
            p.rect_filled(rect(41., 618., 4., 47.), 2. * k, hue(active));
            fit(
                61.,
                629.,
                tail - 70.,
                &line,
                24.,
                if cue.alert {
                    HEATHER
                } else if cue.emphasize {
                    EMBER
                } else {
                    WOOL
                },
            );
        }
        fit(61., if s.captions { 658. } else { 643. }, tail - 70., &credits, 15., DIM);
        if s.progress {
            let x = |t: f32| 42. + 1196. * ((t - plan.intro) / (plan.end - plan.intro).max(0.001)).clamp(0., 1.);
            p.line_segment([at(42., 691.), at(1238., 691.)], Stroke::new(2. * k, LINE));
            p.line_segment([at(42., 691.), at(x(t), 691.)], Stroke::new(3. * k, accent));
            for step in &plan.steps {
                fx::diamond(p, at(x(step.arrival), 691.), 4.2 * k, if t >= step.arrival { hue(step.node) } else { TRACE });
            }
            if s.glow {
                let left = (x(t) - 90.).max(42.);
                fx::horizontal_gradient(p, rect(left, 688., (x(t) - left).max(0.01), 6.), Color32::TRANSPARENT, tint(accent, 0.7));
                fx::glow_disc(p, at(x(t), 691.), 14. * k, tint(bright, 0.62));
            }
            p.circle_filled(at(x(t), 691.), 3.8 * k, WOOL);
        }
    }
}
