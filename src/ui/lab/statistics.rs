//! Before/after comparisons of observed process-start events. These are exploratory
//! counts and tests, separate from the rule matches and the examiner's verdicts.
use super::*;
use crate::hunt::tree::{is_process_start, parent_name};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Scope {
    pub from: Option<f64>,
    pub to: Option<f64>,
    pub processes: bool,
    pub pairs: bool,
}
impl Scope {
    pub fn timed(self, at: f64) -> bool {
        (self.from.is_none() && self.to.is_none()) || (at.is_finite() && self.from.is_none_or(|a| at >= a) && self.to.is_none_or(|b| at <= b))
    }
    pub fn statistical(self) -> bool {
        self.pairs || self.processes
    }
    pub fn label(self) -> String {
        let clock = |s: f64| {
            let at = data::clock(s, true);
            if s.fract() == 0. {
                at
            } else {
                format!("{at}.{:06}", (s.rem_euclid(1.) * 1e6).round() as u32)
            }
        };
        match (self.from, self.to) {
            (None, None) => "All dates".into(),
            (Some(a), None) => format!("From {} UTC", clock(a)),
            (None, Some(b)) => format!("Through {} UTC", clock(b)),
            (Some(a), Some(b)) => {
                let interval = format!("{}  →  {} UTC", clock(a), clock(b));
                if b - a < 60. {
                    interval
                } else {
                    let elapsed = data::span(b - a);
                    format!("{interval}    ·    {}", elapsed.trim_end_matches(" 00 s"))
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub pair: bool,
    pub before: usize,
    pub base: usize,
    pub after: usize,
    pub rows: Vec<usize>,
    pub p: Option<f64>,
    pub q: Option<f64>,
    matched_rule: Option<usize>,
}
impl Finding {
    pub fn new_here(&self) -> bool {
        self.base > 0 && self.before == 0
    }
    pub fn significant(&self) -> bool {
        self.q.is_some_and(|q| q <= 0.05)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    pub records: Vec<Finding>,
    pub tests: usize,
    pub baseline: usize,
    pub starts: usize,
    pub new_count: usize,
    pub significant: usize,
    pub(super) suggested: usize,
}

impl Report {
    /// Pick one comparison without reordering the tests or changing their outcomes.
    /// Prefer significant results, then the earliest hit at the highest severity.
    pub(super) fn link_matches(&mut self, hits: &[Hit], rules: &[Rule]) {
        if self.records.is_empty() || hits.is_empty() {
            return;
        }
        let mut best = None;
        for (i, item) in self.records.iter_mut().enumerate() {
            for &row in &item.rows {
                let first = hits.partition_point(|h| h.row < row);
                for h in hits[first..].iter().take_while(|h| h.row == row) {
                    let level = rules[h.rule].level;
                    if item.matched_rule.is_none_or(|j| rules[j].level < level) {
                        item.matched_rule = Some(h.rule);
                    }
                    if (self.significant > 0 && !item.significant()) || (self.tests > 0 && item.q.is_none()) {
                        continue;
                    }
                    let priority = (std::cmp::Reverse(level), row, item.pair);
                    if best.is_none_or(|old| priority < old) {
                        self.suggested = i;
                        best = Some(priority);
                    }
                }
            }
        }
    }
}

// One-sided Fisher exact test for an increased share of the host/source's
// starts. Sum relative probabilities outwards from the hypergeometric mode.
// The sum of support sizes over all features is linear in observed starts.
fn fisher(before: usize, base: usize, seen: usize, after: usize) -> f64 {
    let count = before + seen;
    let low = count.saturating_sub(base);
    let high = count.min(after);
    if seen == low {
        return 1.;
    }
    let mode = (((count as f64 + 1.) * (after as f64 + 1.) / (base as f64 + after as f64 + 2.)).floor() as usize).clamp(low, high);
    let ratio = |k: usize| (after - k) as f64 / (k + 1) as f64 * ((count - k) as f64 / ((base - (count - k)) + 1) as f64);
    let mut total = 1.;
    let mut tail = if mode >= seen { 1. } else { 0. };
    let mut mass = 1.;
    for k in mode..high {
        mass *= ratio(k);
        total += mass;
        if k + 1 >= seen {
            tail += mass;
        }
        if mass == 0. {
            break;
        }
    }
    mass = 1.;
    for k in (low..mode).rev() {
        mass /= ratio(k);
        total += mass;
        if k >= seen {
            tail += mass;
        }
        if mass == 0. {
            break;
        }
    }
    (tail / total).min(1.)
}

#[derive(Default)]
struct Bucket<'a> {
    base: usize,
    after: usize,
    // Empty creator identifies a process-only bucket.
    counts: HashMap<(&'a str, &'a str), (usize, Vec<usize>)>,
}

pub(super) fn analyze(t: &Timeline, host: Option<usize>, scope: Scope) -> Report {
    let mut report = Report::default();
    let Some(cut) = scope.from.filter(|_| scope.statistical()) else { return report };
    let mut buckets = HashMap::new();
    for (i, r) in t.rows.iter().enumerate() {
        if host.is_some_and(|h| h != r.host_ix as usize)
            || !r.secs.is_finite()
            || scope.to.is_some_and(|b| r.secs > b)
            || !is_process_start(&r.artifact)
            || r.name().is_empty()
        {
            continue;
        }
        let old = r.secs < cut;
        if old {
            report.baseline += 1;
        } else {
            report.starts += 1;
        }
        for pair in [false, true] {
            if !(if pair { scope.pairs } else { scope.processes }) {
                continue;
            }
            let parent = if pair { parent_name(&r.parent) } else { "" };
            if pair && parent.is_empty() {
                continue;
            }
            let bucket = buckets.entry((r.host_ix, r.host.as_ref(), r.artifact.as_ref(), pair)).or_insert_with(Bucket::default);
            let record = bucket.counts.entry((parent, r.name())).or_default();
            if old {
                bucket.base += 1;
                record.0 += 1;
            } else {
                bucket.after += 1;
                record.1.push(i);
            }
        }
    }
    for ((_, _, _, pair), bucket) in buckets {
        if bucket.after == 0 {
            continue;
        }
        // Baseline-only features have p=1 and count towards multiplicity.
        if bucket.base != 0 {
            report.tests += bucket.counts.len();
        }
        for (_, (before, rows)) in bucket.counts {
            if rows.is_empty() {
                continue;
            }
            let p = (bucket.base > 0).then(|| fisher(before, bucket.base, rows.len(), bucket.after));
            report.records.push(Finding { pair, before, base: bucket.base, after: bucket.after, rows, p, q: None, matched_rule: None });
        }
    }
    report.records.sort_by(|a, b| a.p.unwrap_or(2.).total_cmp(&b.p.unwrap_or(2.)).then(a.rows[0].cmp(&b.rows[0])).then(a.pair.cmp(&b.pair)));
    // Benjamini-Hochberg across both selected families and all comparable strata.
    let mut q = 1.0_f64;
    for (rank, test) in report.records.iter_mut().enumerate().rev() {
        if let Some(p) = test.p {
            q = q.min(p * report.tests as f64 / (rank + 1) as f64);
            test.q = Some(q);
        }
        report.new_count += test.new_here() as usize;
        report.significant += test.significant() as usize;
    }
    report
}

impl Finding {
    fn title(&self, t: &Timeline) -> String {
        let row = &t.rows[self.rows[0]];
        if self.pair {
            format!("{} → {}", parent_name(&row.parent), row.name())
        } else {
            row.name().to_owned()
        }
    }
    fn reading(&self) -> &'static str {
        match (self.q, self.significant(), self.new_here()) {
            (None, _, _) => "No earlier starts for this host and source. No comparison possible.",
            (_, true, true) => "New in this window. Its share of starts rose significantly.",
            (_, true, _) => "Its share of starts rose significantly.",
            (_, _, true) => "First seen in this window. No statistically significant increase.",
            _ => "Seen before. No statistically significant increase in its share of starts.",
        }
    }
}

fn comparison(ui: &mut egui::Ui, t: &Timeline, f: &Fired, item: &Finding, w: f32) {
    use theme::*;
    let (box_rect, _) = ui.allocate_exact_size(vec2(w, 119.), Sense::hover());
    let p = ui.painter().with_clip_rect(box_rect.intersect(ui.clip_rect()));
    p.rect_filled(box_rect, 8., PANEL);
    p.rect_stroke(box_rect, 8., Stroke::new(1., LINE), egui::StrokeKind::Inside);
    let at = |x, y| box_rect.min + vec2(x, y);
    let draw = |x, y, text: &str, size, color| {
        p.text(at(x, y), Align2::LEFT_CENTER, text, strong(size), color);
    };
    let row = &t.rows[item.rows[0]];
    let heading = item.title(t);
    let name = short(&heading, (w / 23.) as usize);
    let headline = p.with_clip_rect(Rect::from_min_max(box_rect.min, at(w * 0.56, 36.)).intersect(p.clip_rect()));
    headline.text(at(16., 19.), Align2::LEFT_CENTER, name, strong(18.), WOOL);
    let host = format!("{}    /    {}", row.host, row.artifact);
    let right = p.with_clip_rect(Rect::from_min_max(at(w * 0.57, 0.), box_rect.max).intersect(p.clip_rect()));
    right.text(at(w - 16., 20.), Align2::RIGHT_CENTER, host, mono(12.), DIM);

    let step = ((w - 335.) / item.base.max(item.after) as f32).min(16.);
    for (y, tag, n, total, color) in [(49., "Before cutoff", item.before, item.base, SNOW), (76., "In case", item.rows.len(), item.after, EMBER)] {
        draw(16., y, tag, 14., color);
        if total == 0 {
            draw(144., y, "No baseline", 14., DIM);
            continue;
        }
        let metric = format!("{n} of {total}");
        draw(144., y, &metric, if metric.len() > 12 { 12. } else { 16. }, WOOL);
        let fraction = n as f32 / total as f32;
        let pct = if n > 0 && fraction < 0.001 {
            "<0.1%".into()
        } else if n < total && fraction > 0.999 {
            ">99.9%".into()
        } else {
            format!("{:.1}%", 100. * fraction)
        };
        p.text(at(w - 16., y), Align2::RIGHT_CENTER, pct, mono(15.), color);
        if step >= 5. {
            // One cell per eligible start, grouped by match. This is not a time series.
            for j in 0..total {
                let slot = Rect::from_min_size(at(250. + step * j as f32, y - 6.), vec2(step - 2., 12.));
                p.rect_filled(slot, 2., if j < n { color } else { LINE });
            }
        } else {
            let full = Rect::from_min_size(at(278., y - 5.), vec2(w - 363., 10.));
            p.rect_filled(full, 4., LINE);
            p.rect_filled(Rect::from_min_size(full.min, vec2(full.width() * fraction, 10.)), 4., color);
        }
    }
    let reading = if item.significant() && w >= 800. { format!("{} Change is measured in percentage points.", item.reading()) } else { item.reading().to_owned() };
    draw(16., 101., &reading, 13.5, WOOL);
    if let Some(rule) = item.matched_rule.map(|i| &f.rules[i]).filter(|_| w > if item.significant() { 980. } else { 740. }) {
        right.text(at(w - 16., 101.), Align2::RIGHT_CENTER, format!("Rule match    {}", short(&rule.id, 24)), strong(13.), level_color(rule.level));
    }
}

pub(super) fn results(ui: &mut egui::Ui, t: &Timeline, f: &Fired, selected: &mut usize, significant_only: &mut bool, actions: &mut Vec<Action>) {
    let report = &f.stats;
    if report.significant == 0 {
        *significant_only = false;
    }
    ui.horizontal_wrapped(|ui|{
        if report.significant>0 {
            ui.selectable_value(significant_only,true,format!("Significant increases   {}",report.significant));
            ui.selectable_value(significant_only,false,format!("All patterns   {}",report.records.len()));
        }
        let visible = if *significant_only { report.significant } else { report.records.len() };
        if let Some(item) = report.records.get(if *selected < visible { *selected } else { 0 }) {
            if !item.rows.is_empty() && ui.button(format!("{} events → agentc00pr", item.rows.len()))
                .on_hover_text("Open the in-case events for the selected comparison. Right-click any pattern to send that group.").clicked() {
                actions.push(Action::Agent(item.rows.clone()));
            }
        }
        ui.colored_label(theme::DIM,"Each count shows matches out of eligible starts on this host and source.");
        ui.menu_button("Column guide",|ui|{
            ui.set_width(420.);
            ui.strong("How to read a comparison");
            ui.label("Process or pair    Executable name, or a direct parent → child link.");
            ui.label("Before cutoff    Matches among eligible process starts before the case.");
            ui.label("In case    The same count from the cutoff through the last included event. Pair tests require both names.");
            ui.label("Share change    Difference between the two percentages in percentage points. A rise from 10% to 15% is +5 points.");
            ui.label("Significant    Yes when the share rose with q ≤ 0.05. New means no earlier match in a nonempty baseline. Missing history prevents a test.");
            ui.label("q is the one-sided Fisher p-value adjusted across the hunt with Benjamini–Hochberg. Repeated events can be correlated. A finding alone does not establish malicious intent.");
            ui.label("Host    The computer whose records were compared. Compare updates the chart. Click the pattern to open its events.");
        });
    });
    // The records are sorted by p and adjusted q is nondecreasing. All
    // significant tests therefore form a prefix, with no per-frame filtering.
    let count = if *significant_only { report.significant } else { report.records.len() };
    if *selected >= count {
        *selected = 0;
    }
    if report.records.is_empty() {
        ui.label("No comparable process starts for the chosen features and interval.");
        return;
    }
    let w = (ui.available_width() - 12.).max(1.);
    let chart = w >= 545. && ui.available_height() >= 200.;
    if chart {
        comparison(ui, t, f, &report.records[(*selected).min(report.records.len() - 1)], w);
    } else if report.tests == 0 {
        ui.colored_label(theme::BROOM, "No comparable baseline. These patterns cannot be tested.");
    }
    let compact = w < 830.;
    let layout = if compact { [0.01, 0.32, 0.51, 0.69, 0.89, 1.] } else { [0.01, 0.253, 0.39, 0.525, 0.655, 0.777] };
    let labels = if compact {
        ["PATTERN", "BEFORE", "IN CASE", "SIGNIFICANT?", "", ""]
    } else {
        ["PROCESS  /  PARENT → CHILD", "STARTS BEFORE", "STARTS IN CASE", "SHARE CHANGE", "SIGNIFICANT?", "HOST"]
    };
    let end_x = if chart { w - 85. } else { w };
    let (hdr, _) = ui.allocate_exact_size(vec2(w, 19.), Sense::hover());
    if chart {
        ui.painter().text(hdr.right_center() - vec2(42., 0.), Align2::CENTER_CENTER, "DETAIL", theme::strong(10.), theme::DIM);
    }
    for (name, x) in labels.iter().zip(layout) {
        ui.painter().text(hdr.left_center() + vec2(x * w, 0.), Align2::LEFT_CENTER, *name, theme::strong(10.), theme::DIM);
    }
    egui::ScrollArea::vertical().id_salt(("hunt_stats", *significant_only)).auto_shrink([false, true]).show_rows(ui, 25., count, |ui, range| {
        for i in range {
            let item = &report.records[i];
            let row = &t.rows[item.rows[0]];
            let name = item.title(t);
            let (r, _) = ui.allocate_exact_size(vec2(w, 25.), Sense::hover());
            let mut cells = r;
            cells.max.x = r.left() + end_x;
            let resp = ui.interact(cells, ui.scope_id().with(("pattern", i)), Sense::click());
            if chart {
                let detail = Rect::from_min_max(pos2(cells.right(), r.top()), r.max);
                let active = i == *selected;
                if ui.put(detail, egui::Button::selectable(active, if active { "Selected" } else { "Compare" })).clicked() {
                    *selected = i;
                }
            }
            let col = if item.significant() {
                theme::HEATHER
            } else if item.new_here() {
                theme::EMBER
            } else {
                theme::SNOW
            };
            let p = ui.painter().with_clip_rect(cells.intersect(ui.clip_rect()));
            if chart && i == *selected {
                p.rect_filled(cells, 4., theme::TRAIL_DEEP);
            } else if resp.hovered() {
                p.rect_filled(r, 4., theme::CARD);
            }
            let rate = |n, d| if d == 0 { "No baseline".into() } else { format!("{n} of {d}") };
            let fmt = |q: f64| if q < 0.0001 { "< 0.0001".to_string() } else { format!("= {q:.4}") };
            let q = item.q.map_or("n/a".into(), fmt);
            let delta = if item.base == 0 {
                "No history".into()
            } else {
                format!("{:+.1} pts", 100. * (item.rows.len() as f64 / item.after as f64 - item.before as f64 / item.base as f64))
            };
            let decision = if item.significant() {
                "Yes"
            } else if item.q.is_none() {
                "Untested"
            } else {
                "No"
            };
            let fields = [
                name.clone(),
                rate(item.before, item.base),
                rate(item.rows.len(), item.after),
                if compact { decision.into() } else { delta },
                decision.into(),
                row.host.to_string(),
            ];
            for j in 0..if compact { 4 } else { 6 } {
                let x = layout[j];
                let end = layout.get(j + 1).copied().unwrap_or(1.).min(end_x / w);
                super::super::timeline::cell_text(
                    &p,
                    r.left_center() + vec2(x * w, 0.),
                    (end - x) * w - 7.,
                    &fields[j],
                    if j == 0 || j == 3 || j == 4 { col } else { theme::WOOL },
                );
            }
            super::agent_menu(&resp, &item.rows, actions);
            if resp
                .on_hover_text(format!(
                    "{}   /   {}   /   {}\n{}\n{} tests. Select to open the hunt-window rows.",
                    row.host,
                    row.artifact,
                    name,
                    item.p.map_or("Insufficient history for this source.".into(), |p| format!("One-sided Fisher test   p {}   ·   adjusted q {q}", fmt(p))),
                    report.tests
                ))
                .clicked()
            {
                open_matches(actions, name, item.rows.clone());
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    fn timeline(events: &[(f64, &str, &str, &str, u32)]) -> Timeline {
        let mut t = Timeline::default();
        for &(secs, artifact, parent, child, host_ix) in events {
            t.rows.push(data::Row { secs, artifact: artifact.into(), parent: parent.into(), process: child.into(), host_ix, ..Default::default() });
        }
        t
    }
    #[test]
    fn open_case_keeps_later_days_and_only_named_creators_count_as_pairs() {
        let start = "linux:audit:execve";
        let mut events = vec![(1., start, "systemd", "cron", 0); 31];
        events.push((2., start, "PID: 41", "tool", 0));
        events.push((3., start, "404", "tool", 0));
        events.extend([(864002., start, "cron", "job", 0); 80]);
        let scope = Scope { from: Some(2.), to: None, processes: true, pairs: true };
        let report = analyze(&timeline(&events), None, scope);
        assert_eq!((report.baseline, report.starts, report.significant), (31, 82, 2));
        assert_eq!(report.records.len(), 3);
        assert!(report.records[..2].iter().all(Finding::significant));
        assert!(!report.records[2].significant());
        assert_eq!(report.records[0].rows, report.records[1].rows);
        for item in &report.records[..2] {
            assert_eq!(item.after, if item.pair { 80 } else { 82 });
        }
    }

    #[test]
    fn comparison_keeps_a_new_occurrence_separate_from_a_significant_shift() {
        let start = "evtx:4688";
        let mut events = vec![(1., start, "parent", "common", 0); 39];
        events.extend([(2., start, "parent", "other", 0); 12]);
        events.push((3., start, "parent", "rare", 0));
        events.push((3., start, "parent", "unknown", 1));
        let t = timeline(&events);
        let scope = Scope { from: Some(2.), to: None, processes: true, pairs: true };
        let mut report = analyze(&t, None, scope);
        let mut rules = [Rule::blank(1), Rule::blank(2)];
        rules[0].level = Level::Low;
        rules[1].level = Level::High;
        let hits = [Hit { row: 51, rule: 0 }, Hit { row: 51, rule: 1 }];
        report.link_matches(&hits, &rules);
        let item = report.records.iter().find(|f| f.title(&t) == "rare").unwrap();
        assert_eq!((item.before, item.base, item.rows.len(), item.after), (0, 39, 1, 13));
        assert_eq!(item.matched_rule, Some(1));
        assert!(item.new_here() && !item.significant() && item.reading().contains("No statistically significant increase"));
        assert!((item.p.unwrap() - 0.25).abs() < 1e-10);
        let first = &report.records[report.suggested];
        assert!(first.significant() && first.reading().contains("significantly"));
        let missing = report.records.iter().find(|f| f.rows == [52]).unwrap();
        assert!(missing.reading().contains("No earlier starts") && !missing.new_here());
    }

    #[test]
    fn first_comparison_can_follow_a_rule_match_without_changing_test_order() {
        let a = "evtx:4688";
        let t = timeline(&[(1., a, "p", "x", 0), (2., a, "p", "y", 0), (3., a, "p", "z", 0)]);
        let mut report = analyze(&t, None, Scope { from: Some(2.), to: None, processes: true, pairs: true });
        let order = report.records.iter().map(|r| (r.title(&t), r.q)).collect::<Vec<_>>();
        report.link_matches(&[Hit { row: 2, rule: 0 }], &[Rule::blank(1)]);
        assert_eq!(report.records[report.suggested].title(&t), "z");
        assert_eq!(report.records.iter().map(|r| (r.title(&t), r.q)).collect::<Vec<_>>(), order);
    }

    #[test]
    fn exact_tail_includes_the_observed_table() {
        // C(5,4)*C(5,1) + C(5,5)*C(5,0), divided by C(10,5).
        assert!((fisher(1, 5, 4, 5) - 26. / 252.).abs() < 1e-12);
        assert!((fisher(0, 20, 5, 5) - 1. / 53130.).abs() < 1e-12);
        assert!((fisher(2, 3, 2, 4) - 31. / 35.).abs() < 1e-12);
        assert_eq!(fisher(3, 3, 4, 4), 1.);
        assert_eq!(fisher(1, 1, 0, 1), 1.);
        assert!(fisher(1_000_000, 2_000_000, 10, 20).is_finite());
    }
    #[test]
    fn cutoff_keeps_earlier_context_and_splits_hosts_and_sources() {
        let a = "evtx:4688";
        let t = timeline(&[
            (1., a, "a", "x", 0),
            (2., a, "a", "x", 0),
            (2., a, "a", "y", 1),
            (3., a, "b", "y", 0),
            (4., a, "b", "y", 0),
            (4.1, a, "b", "y", 0),
            (4., "evtx:sysmon:1", "b", "y", 0),
            (3., "wer", "a", "y", 0),
            (f64::NAN, a, "b", "x", 0),
        ]);
        let scope = Scope { from: Some(3.), to: Some(4.), processes: true, pairs: true };
        let r = analyze(&t, Some(0), scope);
        assert_eq!((r.baseline, r.starts, r.tests, r.records.len(), r.new_count, r.significant), (2, 3, 4, 4, 2, 0));
        for record in &r.records[..2] {
            assert_eq!(record.rows, [3, 4]);
            assert_eq!(record.before, 0);
            assert!((record.q.unwrap() - 1. / 3.).abs() < 1e-10);
        }
        assert!(r.records[2..].iter().all(|v| v.q.is_none() && !v.new_here()));
        assert!(!scope.timed(f64::NAN) && Scope::default().timed(f64::NAN));
        let rule = Rule { on: true, conds: vec![Cond::new(Field::Process, Op::Is, "y")], ..Rule::blank(1) };
        let rows: Vec<_> = rules::fire_where(&[rule], &t, Some(0), |s| scope.timed(s)).iter().map(|h| h.row).collect();
        assert_eq!(rows, [3, 4, 6, 7]);
    }
    #[test]
    fn recurring_shift_is_distinct_from_a_new_singleton() {
        let mut rows = vec![(0., "evtx:4688", "a", "x", 0); 50];
        rows.extend(vec![(2., "evtx:4688", "a", "y", 0); 25]);
        rows.push((2., "evtx:4688", "a", "z", 0));
        let report = analyze(&timeline(&rows), None, Scope { from: Some(1.), processes: true, ..Default::default() });
        assert_eq!((report.tests, report.new_count, report.significant), (3, 2, 1));
        assert!(report.records[0].significant() && !report.records[1].significant());
    }
}
