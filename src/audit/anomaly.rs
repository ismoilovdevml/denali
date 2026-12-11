//! Anomalies: is traffic now far from what is usual, and which host drives it?
//!
//! Every metric is a series of per-bucket counts (1-minute buckets globally, 5-minute ones per
//! host). The last complete ~10 minutes are compared with the rest of the last 24 hours: the
//! baseline is the median, the spread the median absolute deviation (scaled to a standard
//! deviation, and never below the Poisson noise of the baseline), so a single earlier burst does
//! not move them. A spike needs a robust z-score of at least [`Z_SPIKE`], at least 1.5 times the
//! baseline and a minimum rate; a drop (an outage, a broken DNS record) needs the mirror. Buckets
//! before the statistics started are not part of the baseline; with less than two hours of
//! history a metric is reported as learning.

use super::stats::Series;
use serde_json::{Value, json};

/// Robust z-score from which a change is flagged.
pub const Z_SPIKE: f64 = 4.0;
/// Length of the "now" window.
pub const WINDOW_MS: u64 = 10 * 60 * 1000;
/// History needed before anything is flagged.
const MIN_HISTORY_MS: u64 = 2 * 3600 * 1000;

/// One metric judged against its baseline.
#[derive(Clone, Debug, PartialEq)]
pub struct Judged {
    /// Mean rate over the last window, per minute.
    pub now_per_min: f64,
    /// Median rate over the history, per minute.
    pub baseline_per_min: f64,
    /// Robust z-score (0 while learning).
    pub z: f64,
    /// "spike", "drop", "normal" or "learning".
    pub state: &'static str,
}

fn median(v: &mut [f64]) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    let n = v.len();
    if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    }
}

/// Judge one count series: `counts` oldest first, the last entry being the current (incomplete)
/// bucket that starts at `last_start_ms`; buckets starting before `since_ms` are unknown.
/// `min_per_min` is the smallest "now" rate worth flagging as a spike.
pub fn judge(
    counts: &[u64],
    step_ms: u64,
    last_start_ms: u64,
    since_ms: u64,
    min_per_min: f64,
) -> Judged {
    let per_min = |c: f64| c * 60_000.0 / step_ms as f64;
    let n = counts.len();
    let learning = Judged {
        now_per_min: 0.0,
        baseline_per_min: 0.0,
        z: 0.0,
        state: "learning",
    };
    if n < 2 || step_ms == 0 {
        return learning;
    }
    // Complete buckets only; the window is the newest ~10 minutes of them.
    let complete = &counts[..n - 1];
    let k = (WINDOW_MS.div_ceil(step_ms) as usize).clamp(1, complete.len());
    let (hist, recent) = complete.split_at(complete.len() - k);
    let first_start = last_start_ms.saturating_sub(step_ms * (n as u64 - 1));
    let known_from = since_ms.saturating_sub(first_start).div_ceil(step_ms) as usize;
    let hist = &hist[known_from.min(hist.len())..];
    let now = recent.iter().sum::<u64>() as f64 / recent.len() as f64;
    let out_now = per_min(now);
    if (hist.len() as u64) * step_ms < MIN_HISTORY_MS
        || known_from > complete.len().saturating_sub(k)
    {
        return Judged {
            now_per_min: out_now,
            ..learning
        };
    }
    let mut h: Vec<f64> = hist.iter().map(|c| *c as f64).collect();
    let base = median(&mut h);
    let mut dev: Vec<f64> = h.iter().map(|x| (x - base).abs()).collect();
    let spread = (1.4826 * median(&mut dev)).max((base + 1.0).sqrt());
    let z = (now - base) / spread;
    let state = if z >= Z_SPIKE && now >= base * 1.5 && out_now >= min_per_min {
        "spike"
    } else if z <= -Z_SPIKE && now <= base * 0.3 && per_min(base) >= min_per_min {
        "drop"
    } else {
        "normal"
    };
    Judged {
        now_per_min: out_now,
        baseline_per_min: per_min(base),
        z: (z * 10.0).round() / 10.0,
        state,
    }
}

/// Column indexes of [`Series::columns`]: requests, blocked, challenged, logged, monitored.
const REQ: usize = 0;
const BLK: usize = 1;
const CHL: usize = 2;
const MON: usize = 4;

/// Judge the requests and the hostile traffic (blocked + challenged + would-block) of a series.
pub fn judge_series(s: &Series, now_ms: u64, since_ms: u64) -> (Judged, Judged) {
    let (start, cols) = s.columns(now_ms);
    let step = s.step_ms();
    let last_start = start + step * (cols.len() as u64).saturating_sub(1);
    let req: Vec<u64> = cols.iter().map(|c| c[REQ]).collect();
    let bad: Vec<u64> = cols.iter().map(|c| c[BLK] + c[CHL] + c[MON]).collect();
    (
        judge(&req, step, last_start, since_ms, 20.0),
        judge(&bad, step, last_start, since_ms, 5.0),
    )
}

pub fn judged_json(j: &Judged) -> Value {
    let change = if j.baseline_per_min > 0.0 {
        Some(((j.now_per_min / j.baseline_per_min - 1.0) * 1000.0).round() / 10.0)
    } else {
        None
    };
    json!({
        "state": j.state,
        "now_per_min": (j.now_per_min * 10.0).round() / 10.0,
        "baseline_per_min": (j.baseline_per_min * 10.0).round() / 10.0,
        "change_pct": change,
        "z": j.z,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const M: u64 = 60_000;

    /// 24 h of 1-minute buckets around `base` (a small wobble), then `tail` for the newest ones.
    fn series(base: u64, tail: &[u64]) -> Vec<u64> {
        let mut v: Vec<u64> = (0..1440 - tail.len() - 1)
            .map(|i| base + (i as u64 % 5))
            .collect();
        v.extend_from_slice(tail);
        v.push(3); // the current, incomplete bucket
        v
    }

    #[test]
    fn a_spike_a_drop_and_ordinary_noise() {
        let last = 1440 * M * 100;
        let spike = judge(&series(100, &[420; 10]), M, last, 0, 20.0);
        assert_eq!(spike.state, "spike", "{spike:?}");
        assert!(spike.now_per_min > 400.0 && spike.baseline_per_min < 110.0);
        let normal = judge(&series(100, &[104; 10]), M, last, 0, 20.0);
        assert_eq!(normal.state, "normal", "{normal:?}");
        let drop = judge(&series(100, &[2; 10]), M, last, 0, 20.0);
        assert_eq!(drop.state, "drop", "{drop:?}");
        // Quiet series: from 0-1 per minute to 6 is not worth an alarm (minimum rate).
        let quiet = judge(&series(0, &[6; 10]), M, last, 0, 20.0);
        assert_eq!(quiet.state, "normal", "{quiet:?}");
    }

    #[test]
    fn one_old_burst_does_not_move_the_baseline() {
        let last = 1440 * M * 100;
        let mut v = series(100, &[400; 10]);
        for x in v.iter_mut().take(300).skip(200) {
            *x = 5_000;
        }
        let j = judge(&v, M, last, 0, 20.0);
        assert_eq!(j.state, "spike", "{j:?}");
        assert!(j.baseline_per_min < 110.0);
    }

    #[test]
    fn young_statistics_are_learning() {
        let last = 1440 * M * 100;
        let first = last - 1439 * M;
        // Started an hour ago: not enough history.
        let j = judge(&series(100, &[420; 10]), M, last, last - 60 * M, 20.0);
        assert_eq!(j.state, "learning");
        // Started 3 hours ago: enough.
        let j = judge(&series(100, &[420; 10]), M, last, last - 180 * M, 20.0);
        assert_eq!(j.state, "spike");
        assert!(first < last);
    }

    #[test]
    fn five_minute_buckets_per_host() {
        let step = 5 * M;
        let mut v: Vec<u64> = vec![50; 285];
        v.extend_from_slice(&[400, 420]);
        v.push(10);
        let last = 288 * step * 1000;
        let j = judge(&v, step, last, 0, 20.0);
        assert_eq!(j.state, "spike", "{j:?}");
        assert!((j.now_per_min - 82.0).abs() < 0.1, "{j:?}");
        assert!((j.baseline_per_min - 10.0).abs() < 0.1);
    }
}
