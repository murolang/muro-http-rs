//! RFC 9110 IMF-fixdate, cached for the current second.

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

struct Cache {
    second: u64,
    text: String,
}

static DATE: Mutex<Option<Cache>> = Mutex::new(None);

/// 29-byte IMF-fixdate such as `Sun, 06 Nov 1994 08:49:37 GMT`.
pub fn imf_fixdate() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(guard) = DATE.lock()
        && let Some(cache) = guard.as_ref()
        && cache.second == now
    {
        return cache.text.clone();
    }
    let text = format_imf(now);
    if let Ok(mut guard) = DATE.lock() {
        *guard = Some(Cache {
            second: now,
            text: text.clone(),
        });
    }
    text
}

fn format_imf(unix: u64) -> String {
    let (y, mo, d, hh, mm, ss, dow) = civil_from_unix(unix);
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        DAYS[dow],
        d,
        MONTHS[mo - 1],
        y,
        hh,
        mm,
        ss
    )
}

/// Civil date from Unix seconds, plus ISO weekday (Mon = 0).
fn civil_from_unix(unix: u64) -> (i32, usize, u32, u32, u32, u32, usize) {
    let ss = (unix % 60) as u32;
    let mm = ((unix / 60) % 60) as u32;
    let hh = ((unix / 3600) % 24) as u32;
    let days = (unix / 86400) as i64;
    // 1970-01-01 was a Thursday; ISO Mon=0 => Thu=3.
    let dow = ((days + 3).rem_euclid(7)) as usize;
    let (y, mo, d) = civil_from_days(days);
    (y, mo, d, hh, mm, ss, dow)
}

fn civil_from_days(mut z: i64) -> (i32, usize, u32) {
    // Howard Hinnant civil_from_days, shifted so 0 = 1970-01-01.
    z += 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 } as usize;
    let y = if mo <= 2 { y + 1 } else { y };
    (y as i32, mo, d)
}

#[cfg(test)]
mod tests {
    use super::format_imf;

    #[test]
    fn rfc9110_example() {
        // 6 Nov 1994 08:49:37 GMT
        assert_eq!(format_imf(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
    }
}
