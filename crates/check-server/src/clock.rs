//! Clock seam. Everything that reads the wall clock goes through [`Clock`] so the offline tests
//! (and the pages golden replay) can pin time.

use std::time::{SystemTime, UNIX_EPOCH};

/// Milliseconds since the Unix epoch — the same unit as JavaScript's `Date.now()`.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> i64;
}

/// The production clock: reads the system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }
}

/// A clock frozen at one instant (or advanced by the test).
pub struct FixedClock {
    now_ms: std::sync::atomic::AtomicI64,
}

impl FixedClock {
    pub fn new(now_ms: i64) -> Self {
        Self {
            now_ms: std::sync::atomic::AtomicI64::new(now_ms),
        }
    }

    pub fn set(&self, now_ms: i64) {
        self.now_ms
            .store(now_ms, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Clock for FixedClock {
    fn now_ms(&self) -> i64 {
        self.now_ms.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Days since the Unix epoch → (year, month, day). Howard Hinnant's civil-from-days algorithm.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn split_ms(ms: i64) -> (i64, u32, u32, i64, i64, i64, i64) {
    let days = ms.div_euclid(86_400_000);
    let rem = ms.rem_euclid(86_400_000);
    let (year, month, day) = civil_from_days(days);
    let hour = rem / 3_600_000;
    let minute = (rem % 3_600_000) / 60_000;
    let second = (rem % 60_000) / 1000;
    let millis = rem % 1000;
    (year, month, day, hour, minute, second, millis)
}

/// `new Date(ms).toISOString()` — always `YYYY-MM-DDTHH:MM:SS.sssZ`.
pub fn iso_from_ms(ms: i64) -> String {
    let (year, month, day, hour, minute, second, millis) = split_ms(ms);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// `new Date(ms).toUTCString()` — `Fri, 01 Jan 2027 12:00:00 GMT`.
pub fn utc_string_from_ms(ms: i64) -> String {
    let (year, month, day, hour, minute, second, _) = split_ms(ms);
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    // 1970-01-01 was a Thursday; day 0 → index 0.
    let weekday = DAYS[(ms.div_euclid(86_400_000).rem_euclid(7)) as usize];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{weekday}, {day:02} {} {year:04} {hour:02}:{minute:02}:{second:02} GMT",
        MONTHS[(month - 1) as usize]
    )
}

/// Parse the canonical ISO form the server (and the recorded fixtures) emit:
/// `YYYY-MM-DDTHH:MM:SS.sssZ`. Returns `None` for anything else.
pub fn parse_iso_ms(iso: &str) -> Option<i64> {
    let bytes = iso.as_bytes();
    if bytes.len() != 24
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'.'
        || bytes[23] != b'Z'
    {
        return None;
    }
    let num = |from: usize, to: usize| -> Option<i64> { iso.get(from..to)?.parse::<i64>().ok() };
    let year = num(0, 4)?;
    let month = num(5, 7)?;
    let day = num(8, 10)?;
    let hour = num(11, 13)?;
    let minute = num(14, 16)?;
    let second = num(17, 19)?;
    let millis = num(20, 23)?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // days_from_civil (inverse of civil_from_days)
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    Some(days * 86_400_000 + hour * 3_600_000 + minute * 60_000 + second * 1000 + millis)
}

/// `new Date(checkedAt).toUTCString()` from the ISO string stored on a report.
pub fn utc_string_from_iso(iso: &str) -> String {
    match parse_iso_ms(iso) {
        Some(ms) => utc_string_from_ms(ms),
        None => iso.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_matches_the_fixture_clock() {
        assert_eq!(iso_from_ms(1_798_804_800_000), "2027-01-01T12:00:00.000Z");
        assert_eq!(
            utc_string_from_ms(1_798_804_800_000),
            "Fri, 01 Jan 2027 12:00:00 GMT"
        );
        assert_eq!(
            parse_iso_ms("2027-01-01T12:00:00.000Z"),
            Some(1_798_804_800_000)
        );
    }

    #[test]
    fn iso_handles_millis_and_odd_dates() {
        assert_eq!(iso_from_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(utc_string_from_ms(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        // 2024-02-29T23:59:59.123Z
        let leap = parse_iso_ms("2024-02-29T23:59:59.123Z").unwrap();
        assert_eq!(iso_from_ms(leap), "2024-02-29T23:59:59.123Z");
        // A negative epoch time (pre-1970) must round-trip.
        let neg = parse_iso_ms("1969-12-31T23:59:59.500Z").unwrap();
        assert_eq!(neg, -500);
        assert_eq!(iso_from_ms(neg), "1969-12-31T23:59:59.500Z");
    }
}
