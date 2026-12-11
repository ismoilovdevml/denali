//! When scheduled reports (`[[alert.report]]`) are due: plain calendar arithmetic on a fixed UTC
//! offset (no daylight-saving rules; set the offset you want the report time to follow).

use super::config::{Every, ReportSchedule};

const DAY: i64 = 86_400_000;

/// Days since 1970-01-01 -> (year, month 1-12, day 1-31). (H. Hinnant's civil_from_days.)
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// (year, month, day) -> days since 1970-01-01.
fn days(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The latest scheduled time at or before `now_ms` (Unix ms).
pub fn last_slot(s: &ReportSchedule, now_ms: u64) -> Result<u64, String> {
    let off = s.offset_minutes()? * 60_000;
    let tod = i64::from(s.at_minutes()?) * 60_000;
    let want = s.day_number()?;
    let local = now_ms as i64 + off;
    let today = local.div_euclid(DAY);
    let slot = match s.every {
        Every::Daily => {
            let c = today * DAY + tod;
            if c > local { c - DAY } else { c }
        }
        Every::Weekly => {
            // 1970-01-01 was a Thursday (Monday = 0 -> 3).
            let wd = (today + 3).rem_euclid(7);
            let back = (wd - i64::from(want)).rem_euclid(7);
            let c = (today - back) * DAY + tod;
            if c > local { c - 7 * DAY } else { c }
        }
        Every::Monthly => {
            let (y, m, _) = civil(today);
            let c = days(y, m, want) * DAY + tod;
            if c > local {
                let (y, m) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
                days(y, m, want) * DAY + tod
            } else {
                c
            }
        }
    };
    Ok((slot - off).max(0) as u64)
}

/// The first scheduled time after `now_ms`.
pub fn next_slot(s: &ReportSchedule, now_ms: u64) -> Result<u64, String> {
    let last = last_slot(s, now_ms)? as i64;
    Ok(match s.every {
        Every::Daily => last + DAY,
        Every::Weekly => last + 7 * DAY,
        Every::Monthly => {
            let off = s.offset_minutes()? * 60_000;
            let local = last + off;
            let (y, m, d) = civil(local.div_euclid(DAY));
            let (y, m) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
            days(y, m, d) * DAY + local.rem_euclid(DAY) - off
        }
    } as u64)
}

/// What to do with a schedule at `now_ms`, given the slot it last handled.
#[derive(Debug, PartialEq, Eq)]
pub enum Due {
    /// Nothing new.
    No,
    /// Send for this slot.
    Send(u64),
    /// This slot passed more than `catch_up_ms` ago (the node was down): skip it.
    Missed(u64),
}

pub fn due(s: &ReportSchedule, now_ms: u64, handled: Option<u64>, catch_up_ms: u64) -> Due {
    let Ok(slot) = last_slot(s, now_ms) else {
        return Due::No;
    };
    if handled.is_some_and(|h| h >= slot) {
        return Due::No;
    }
    if now_ms.saturating_sub(slot) <= catch_up_ms {
        Due::Send(slot)
    } else {
        Due::Missed(slot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(y: i64, m: u32, d: u32, h: i64, min: i64) -> u64 {
        (days(y, m, d) * DAY + (h * 60 + min) * 60_000) as u64
    }

    fn sched(every: Every, day: Option<&str>, at: &str, off: &str) -> ReportSchedule {
        ReportSchedule {
            name: "r".into(),
            every,
            day: day.map(String::from),
            at: at.into(),
            utc_offset: off.into(),
            channels: vec!["c".into()],
            ..Default::default()
        }
    }

    #[test]
    fn calendar_round_trips() {
        for d in [-1000, 0, 59, 60, 365, 10_957, 20_000, 30_000] {
            let (y, m, dd) = civil(d);
            assert_eq!(days(y, m, dd), d);
        }
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(days(2024, 2, 29)), (2024, 2, 29));
    }

    #[test]
    fn slots() {
        // 2026-12-07 is a Monday.
        let s = sched(Every::Weekly, Some("mon"), "09:00", "+05:00");
        // Monday 09:00 at +05:00 = 04:00 UTC.
        let now = ms(2026, 12, 9, 12, 0); // Wednesday
        assert_eq!(last_slot(&s, now).unwrap(), ms(2026, 12, 7, 4, 0));
        assert_eq!(next_slot(&s, now).unwrap(), ms(2026, 12, 14, 4, 0));
        // Exactly at the slot: that slot.
        assert_eq!(
            last_slot(&s, ms(2026, 12, 7, 4, 0)).unwrap(),
            ms(2026, 12, 7, 4, 0)
        );
        // One minute before: the previous week.
        assert_eq!(
            last_slot(&s, ms(2026, 12, 7, 3, 59)).unwrap(),
            ms(2026, 11, 30, 4, 0)
        );
        // Daily 08:00 UTC.
        let d = sched(Every::Daily, None, "08:00", "+00:00");
        assert_eq!(
            last_slot(&d, ms(2026, 1, 1, 7, 0)).unwrap(),
            ms(2025, 12, 31, 8, 0)
        );
        assert_eq!(
            next_slot(&d, ms(2026, 1, 1, 7, 0)).unwrap(),
            ms(2026, 1, 1, 8, 0)
        );
        // Monthly on the 1st, 06:30 at -03:00 (09:30 UTC); across a year boundary.
        let m = sched(Every::Monthly, Some("1"), "06:30", "-03:00");
        assert_eq!(
            last_slot(&m, ms(2027, 1, 1, 9, 0)).unwrap(),
            ms(2026, 12, 1, 9, 30)
        );
        assert_eq!(
            next_slot(&m, ms(2027, 1, 1, 9, 0)).unwrap(),
            ms(2027, 1, 1, 9, 30)
        );
        assert_eq!(
            next_slot(&m, ms(2027, 1, 20, 0, 0)).unwrap(),
            ms(2027, 2, 1, 9, 30)
        );
    }

    #[test]
    fn due_sends_once_and_skips_stale_slots() {
        let s = sched(Every::Daily, None, "08:00", "+00:00");
        let slot = ms(2026, 6, 1, 8, 0);
        let hour = 3_600_000;
        assert_eq!(due(&s, slot + 60_000, None, hour), Due::Send(slot));
        assert_eq!(due(&s, slot + 60_000, Some(slot), hour), Due::No);
        assert_eq!(
            due(&s, slot + 2 * hour, Some(slot - DAY as u64), hour),
            Due::Missed(slot)
        );
    }
}
