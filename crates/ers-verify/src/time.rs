//! Points in time.
//!
//! Certificate and CRL times (`x509::Time`) are whole seconds. `genTime` may
//! carry a fraction of up to nine digits (Bouncy Castle refuses more), and is
//! compared with full precision as an [`Instant`]. The reference time `T_ref`
//! is the verification time truncated to the second: one fixed instant at
//! which every rule is evaluated exactly, and which the report names. The
//! report and the error values hold `genTime` and `T_ref` as [`Instant`], so
//! they are exact on every platform.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bouncycastle_pkix::asn1::GeneralizedTime;
use bouncycastle_pkix::x509::{Certificate, Time};

use crate::VerifyError;

/// Seconds since the Unix epoch of a proleptic Gregorian UTC date and time.
fn seconds(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> i64 {
    // Days from civil (H. Hinnant, "chrono-Compatible Low-Level Date Algorithms").
    let month = i64::from(month);
    let year = i64::from(year) - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second)
}

/// Calendar fields `(year, month, day, hour, minute, second)` of `seconds`
/// since the Unix epoch.
fn fields(seconds: i64) -> (i64, u8, u8, u8, u8, u8) {
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    // Civil from days (same source as `seconds`).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    // Every value below is within the range of `u8` by construction.
    let narrow = |value: i64| u8::try_from(value).unwrap_or(u8::MAX);
    (
        year,
        narrow(month),
        narrow(day),
        narrow(rest / 3_600),
        narrow(rest % 3_600 / 60),
        narrow(rest % 60),
    )
}

/// `time` in UTC as `YYYY-MM-DDTHH:MM:SS[.fraction]Z` (RFC 3339), with every
/// nonzero fractional digit that `SystemTime` holds, as [`Instant`] writes
/// it.
pub fn format_time(time: SystemTime) -> String {
    let (seconds, nanos) = match time.duration_since(UNIX_EPOCH) {
        Ok(after) => (
            i64::try_from(after.as_secs()).unwrap_or(i64::MAX),
            after.subsec_nanos(),
        ),
        Err(before) => {
            let before = before.duration();
            let whole = i64::try_from(before.as_secs()).unwrap_or(i64::MAX);
            match before.subsec_nanos() {
                0 => (-whole, 0),
                fraction => (-whole - 1, NANOS_PER_SECOND - fraction),
            }
        }
    };
    Instant { seconds, nanos }.to_string()
}

/// Parse a UTC time written `YYYY-MM-DDTHH:MM:SSZ` (RFC 3339, whole seconds,
/// `Z` only), as on the command line. `None` for any other form or an
/// invalid date or time.
pub fn parse_time(text: &str) -> Option<SystemTime> {
    let bytes = text.as_bytes();
    let separators = [
        (4, b'-'),
        (7, b'-'),
        (10, b'T'),
        (13, b':'),
        (16, b':'),
        (19, b'Z'),
    ];
    if bytes.len() != 20 || separators.iter().any(|&(at, c)| bytes.get(at) != Some(&c)) {
        return None;
    }
    let number = |from: usize, to: usize| -> Option<u16> {
        let digits = text.get(from..to)?;
        digits
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| digits.parse().ok())?
    };
    let narrow = |value: u16| u8::try_from(value).ok();
    let year = number(0, 4)?;
    let month = narrow(number(5, 7)?)?;
    let day = narrow(number(8, 10)?)?;
    let hour = narrow(number(11, 13)?)?;
    let minute = narrow(number(14, 16)?)?;
    let second = narrow(number(17, 19)?)?;
    // Bouncy Castle checks the ranges, the days of the month included.
    GeneralizedTime::new(year, month, day, hour, minute, second, 0).ok()?;
    system_time(seconds(year, month, day, hour, minute, second)).ok()
}

/// Seconds since the Unix epoch of a certificate time.
pub(crate) fn x509_seconds(time: &Time) -> i64 {
    let (year, month, day, hour, minute, second) = time.fields();
    seconds(year, month, day, hour, minute, second)
}

/// Nanoseconds per second.
const NANOS_PER_SECOND: u32 = 1_000_000_000;

/// A point in time to the nanosecond, independent of the platform: whole
/// seconds since the Unix epoch, signed because a `GeneralizedTime` can
/// predate 1970, and the fraction of that second in nanoseconds, always in
/// `[0, 1_000_000_000)`. The report holds `genTime` and `T_ref` in this form;
/// unlike `SystemTime` (100 ns on Windows), it loses no digit.
///
/// The derived ordering compares `seconds` first, then `nanos` (declaration
/// order). With the normalized fraction, this is chronological order, also
/// before 1970: -0.5 s is `{ seconds: -1, nanos: 500_000_000 }`.
///
/// `Display` writes UTC as `YYYY-MM-DDTHH:MM:SS[.fraction]Z` (RFC 3339) with
/// every nonzero fractional digit down to the nanosecond.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instant {
    seconds: i64,
    nanos: u32,
}

impl Instant {
    /// The instant `nanos` nanoseconds after the start of second `seconds`;
    /// `None` unless `nanos` is below one second.
    pub fn new(seconds: i64, nanos: u32) -> Option<Self> {
        (nanos < NANOS_PER_SECOND).then_some(Self { seconds, nanos })
    }

    /// The start of second `seconds` since the Unix epoch.
    pub(crate) const fn from_seconds(seconds: i64) -> Self {
        Self { seconds, nanos: 0 }
    }

    /// The `genTime` of a token with its full fraction. Bouncy Castle keeps
    /// at most nine fractional digits and refuses more when decoding.
    pub(crate) fn of_generalized(time: &GeneralizedTime) -> Result<Self, VerifyError> {
        let whole = seconds(
            time.year(),
            time.month(),
            time.day(),
            time.hour(),
            time.minute(),
            time.second(),
        );
        Self::new(whole, time.nanos()).ok_or(VerifyError::MalformedDer { offset: 0 })
    }

    /// A certificate or CRL time, which has no fraction.
    pub(crate) fn of_x509(time: &Time) -> Self {
        Self::from_seconds(x509_seconds(time))
    }

    /// The whole seconds since the Unix epoch, without the fraction
    /// (rounded down, also before 1970).
    pub const fn seconds(self) -> i64 {
        self.seconds
    }

    /// The fraction of the second in nanoseconds, in `[0, 1_000_000_000)`.
    pub const fn nanos(self) -> u32 {
        self.nanos
    }

    /// The time from `earlier` to this instant; `None` if `earlier` is
    /// later.
    pub fn duration_since(self, earlier: Instant) -> Option<Duration> {
        // In i128 no difference of two instants overflows.
        let total = |instant: Instant| {
            i128::from(instant.seconds) * i128::from(NANOS_PER_SECOND) + i128::from(instant.nanos)
        };
        let nanos = total(self) - total(earlier);
        let per_second = i128::from(NANOS_PER_SECOND);
        Some(Duration::new(
            u64::try_from(nanos / per_second).ok()?,
            u32::try_from(nanos % per_second).ok()?,
        ))
    }
}

impl fmt::Display for Instant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (year, month, day, hour, minute, second) = fields(self.seconds);
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}"
        )?;
        if self.nanos != 0 {
            let fraction = format!("{:09}", self.nanos);
            write!(f, ".{}", fraction.trim_end_matches('0'))?;
        }
        f.write_str("Z")
    }
}

/// Proof that G1 holds. Only [`check_gen_time_not_after_reference`] creates
/// it.
#[derive(Debug)]
pub(crate) struct GenTimeNotAfterReference(());

/// Proof that G2 holds. Only [`check_gen_time_within_tsa_validity`] creates
/// it.
#[derive(Debug)]
pub(crate) struct GenTimeWithinTsaValidity(());

/// G1 with the nominal `genTime` at full precision: `genTime ≤ T_ref`. Equal
/// times are inside; `genTime` keeps its fraction, so 12:00:00.5 is after a
/// `T_ref` of 12:00:00. A violation is
/// [`VerifyError::GenTimeAfterReferenceTime`], which the verdict classifies as
/// indeterminate: `T_ref` is supplied by the caller.
pub(crate) fn check_gen_time_not_after_reference(
    gen_time: Instant,
    reference_time: Instant,
) -> Result<GenTimeNotAfterReference, VerifyError> {
    if gen_time > reference_time {
        return Err(VerifyError::GenTimeAfterReferenceTime {
            gen_time,
            reference_time,
        });
    }
    Ok(GenTimeNotAfterReference(()))
}

/// G2 with the nominal `genTime` at full precision: `notBefore(x0) ≤ genTime
/// ≤ notAfter(x0)`. Equal times are inside; 12:00:00.5 is after a
/// `notAfter` of 12:00:00. Independent of `T_ref`.
pub(crate) fn check_gen_time_within_tsa_validity(
    gen_time: Instant,
    x0: &Certificate<'_>,
) -> Result<GenTimeWithinTsaValidity, VerifyError> {
    let validity = &x0.tbs().validity;
    if gen_time < Instant::of_x509(&validity.not_before)
        || gen_time > Instant::of_x509(&validity.not_after)
    {
        return Err(VerifyError::GenTimeOutsideTsaValidity { gen_time });
    }
    Ok(GenTimeWithinTsaValidity(()))
}

/// The last supported instant, 9999-12-31T23:59:59Z, in seconds since the
/// Unix epoch.
const LAST_SUPPORTED_SECOND: u64 = 253_402_300_799;

/// The reference time `T_ref`: the verification time truncated to the
/// second, as an [`Instant`] and as the `x509::Time` that path validation
/// uses. Every rule that needs it is evaluated at exactly this instant.
/// The verification time itself must lie from 1970-01-01T00:00:00Z to
/// 9999-12-31T23:59:59Z inclusive; it is checked before truncation, so
/// 9999-12-31T23:59:59.5Z is out of range.
pub(crate) fn reference_time(time: SystemTime) -> Result<(Instant, Time), VerifyError> {
    let since_epoch = time
        .duration_since(UNIX_EPOCH)
        .map_err(|_| VerifyError::TimeOutOfRange)?;
    if since_epoch > Duration::from_secs(LAST_SUPPORTED_SECOND) {
        return Err(VerifyError::TimeOutOfRange);
    }
    let secs = i64::try_from(since_epoch.as_secs()).map_err(|_| VerifyError::TimeOutOfRange)?;
    let (year, month, day, hour, minute, second) = fields(secs);
    // `Time::new` of Bouncy Castle accepts the year 10000 and encodes it as
    // the year 0; the range check above excludes it.
    let year = u16::try_from(year).map_err(|_| VerifyError::TimeOutOfRange)?;
    let x509 = Time::new(year, month, day, hour, minute, second)
        .map_err(|_| VerifyError::TimeOutOfRange)?;
    Ok((Instant::from_seconds(secs), x509))
}

/// The `SystemTime` of `seconds` since the Unix epoch.
pub(crate) fn system_time(seconds: i64) -> Result<SystemTime, VerifyError> {
    let offset = Duration::from_secs(seconds.unsigned_abs());
    let time = if seconds >= 0 {
        UNIX_EPOCH.checked_add(offset)
    } else {
        UNIX_EPOCH.checked_sub(offset)
    };
    time.ok_or(VerifyError::TimeOutOfRange)
}

#[cfg(test)]
mod tests {
    use super::*;

    const JAN_15_2027: i64 = 1_799_971_200;

    #[test]
    fn seconds_counts_from_the_epoch() {
        assert_eq!(seconds(1970, 1, 1, 0, 0, 0), 0);
        assert_eq!(seconds(2027, 1, 15, 0, 0, 0), JAN_15_2027);
        assert_eq!(seconds(2028, 2, 29, 23, 59, 59), 1_835_481_599);
    }

    #[test]
    fn fields_invert_seconds() {
        for value in [
            0,
            JAN_15_2027,
            1_835_481_599,
            1_835_481_600,
            253_402_300_799,
        ] {
            let (year, month, day, hour, minute, second) = fields(value);
            let year = u16::try_from(year).unwrap();
            assert_eq!(seconds(year, month, day, hour, minute, second), value);
        }
        assert_eq!(fields(1_835_481_600), (2028, 3, 1, 0, 0, 0));
    }

    #[test]
    fn reference_time_truncates_to_the_second() {
        let time = UNIX_EPOCH + Duration::from_millis(1_799_971_200_999);
        let (instant, x509) = reference_time(time).unwrap();
        assert_eq!(instant, Instant::from_seconds(JAN_15_2027));
        assert_eq!(x509.fields(), (2027, 1, 15, 0, 0, 0));
    }

    #[test]
    fn reference_time_rejects_times_out_of_range() {
        let before_epoch = UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(
            reference_time(before_epoch),
            Err(VerifyError::TimeOutOfRange)
        );
        // 10000-01-01T00:00:00Z
        let after_9999 = UNIX_EPOCH + Duration::from_secs(253_402_300_800);
        assert_eq!(reference_time(after_9999), Err(VerifyError::TimeOutOfRange));
    }

    /// The smallest step after `time` that `SystemTime` represents on this
    /// platform: 1 ns on Linux and macOS, 100 ns on Windows.
    fn smallest_step_after(time: SystemTime) -> Duration {
        let mut step = Duration::from_nanos(1);
        while time + step == time {
            step *= 10;
        }
        step
    }

    // Check the range before truncation. The last full second of
    // 9999 is inside, the smallest step later is outside.
    #[test]
    fn reference_time_range_ends_at_the_last_full_second_of_9999() {
        let last = UNIX_EPOCH + Duration::from_secs(LAST_SUPPORTED_SECOND);
        let (instant, x509) = reference_time(last).unwrap();
        assert_eq!(instant, Instant::from_seconds(253_402_300_799));
        assert_eq!(x509.fields(), (9999, 12, 31, 23, 59, 59));
        let just_later = last + smallest_step_after(last);
        assert_eq!(reference_time(just_later), Err(VerifyError::TimeOutOfRange));
        assert_eq!(
            reference_time(UNIX_EPOCH),
            Ok((
                Instant::from_seconds(0),
                Time::new(1970, 1, 1, 0, 0, 0).unwrap()
            ))
        );
    }

    #[test]
    fn gen_time_not_after_reference_includes_equal_times() {
        let t_ref = Instant::from_seconds(JAN_15_2027);
        assert!(check_gen_time_not_after_reference(t_ref, t_ref).is_ok());
        let later = Instant::new(JAN_15_2027, 1).unwrap();
        assert_eq!(
            check_gen_time_not_after_reference(later, t_ref).map(|_| ()),
            Err(VerifyError::GenTimeAfterReferenceTime {
                gen_time: later,
                reference_time: t_ref,
            })
        );
    }

    #[test]
    fn system_time_inverts_seconds() {
        assert_eq!(
            system_time(JAN_15_2027),
            Ok(UNIX_EPOCH + Duration::from_secs(1_799_971_200))
        );
        assert_eq!(
            system_time(-86_400),
            Ok(UNIX_EPOCH - Duration::from_secs(86_400))
        );
    }

    #[test]
    fn instant_orders_by_seconds_then_nanos() {
        let at = |seconds, nanos| Instant::new(seconds, nanos).unwrap();
        // Equal seconds, different fractions.
        assert!(at(JAN_15_2027, 0) < at(JAN_15_2027, 1));
        assert!(at(JAN_15_2027, 500_000_000) < at(JAN_15_2027, 999_999_999));
        assert_eq!(at(JAN_15_2027, 7), at(JAN_15_2027, 7));
        // A greater second wins over any fraction.
        assert!(at(JAN_15_2027, 999_999_999) < at(JAN_15_2027 + 1, 0));
        // Before 1970: -1.5 s < -0.5 s < 0 s < 0.5 s.
        assert!(at(-2, 500_000_000) < at(-1, 500_000_000));
        assert!(at(-1, 500_000_000) < Instant::from_seconds(0));
        assert!(Instant::from_seconds(0) < at(0, 500_000_000));
        assert!(at(-1, 999_999_999) < Instant::from_seconds(0));
    }

    #[test]
    fn instant_rejects_a_fraction_of_one_second_or_more() {
        assert_eq!(
            Instant::new(0, 999_999_999).map(|i| i.nanos),
            Some(999_999_999)
        );
        assert_eq!(Instant::new(0, 1_000_000_000), None);
        assert_eq!(Instant::new(-1, u32::MAX), None);
    }

    #[test]
    fn instant_of_generalized_keeps_the_fraction() {
        let time = GeneralizedTime::new(2026, 6, 1, 12, 0, 0, 700_000_000).unwrap();
        let instant = Instant::of_generalized(&time).unwrap();
        let whole = seconds(2026, 6, 1, 12, 0, 0);
        assert_eq!(instant, Instant::new(whole, 700_000_000).unwrap());
        assert!(instant > Instant::from_seconds(whole));
        assert!(instant < Instant::from_seconds(whole + 1));
        let early = GeneralizedTime::new(1969, 12, 31, 23, 59, 59, 250_000_000).unwrap();
        assert_eq!(
            Instant::of_generalized(&early).unwrap(),
            Instant::new(-1, 250_000_000).unwrap()
        );
    }

    #[test]
    fn instant_accessors_return_seconds_and_nanos() {
        let instant = Instant::new(JAN_15_2027, 123_456_789).unwrap();
        assert_eq!(
            (instant.seconds(), instant.nanos()),
            (JAN_15_2027, 123_456_789)
        );
        let early = Instant::new(-1, 500_000_000).unwrap();
        assert_eq!((early.seconds(), early.nanos()), (-1, 500_000_000));
    }

    #[test]
    fn instant_displays_every_nonzero_digit() {
        let at = |nanos| Instant::new(JAN_15_2027, nanos).unwrap().to_string();
        assert_eq!(at(0), "2027-01-15T00:00:00Z");
        assert_eq!(at(120_000_000), "2027-01-15T00:00:00.12Z");
        assert_eq!(at(123_456_789), "2027-01-15T00:00:00.123456789Z");
        assert_eq!(at(1), "2027-01-15T00:00:00.000000001Z");
        assert_eq!(
            Instant::new(-1, 500_000_000).unwrap().to_string(),
            "1969-12-31T23:59:59.5Z"
        );
        assert_eq!(
            Instant::from_seconds(LAST_SUPPORTED_SECOND as i64).to_string(),
            "9999-12-31T23:59:59Z"
        );
    }

    #[test]
    fn instant_display_does_not_round_or_pad() {
        // No rounding to fewer digits, no trailing zeros, no empty fraction.
        let instant = Instant::new(JAN_15_2027, 999_999_999).unwrap();
        assert_eq!(instant.to_string(), "2027-01-15T00:00:00.999999999Z");
        assert_ne!(instant.to_string(), "2027-01-15T00:00:01Z");
        assert!(
            !Instant::new(JAN_15_2027, 100_000_000)
                .unwrap()
                .to_string()
                .contains(".10")
        );
    }

    #[test]
    fn instant_duration_since_is_exact() {
        let earlier = Instant::new(JAN_15_2027, 900_000_000).unwrap();
        let later = Instant::new(JAN_15_2027 + 2, 100_000_001).unwrap();
        assert_eq!(
            later.duration_since(earlier),
            Some(Duration::new(1, 200_000_001))
        );
        assert_eq!(earlier.duration_since(earlier), Some(Duration::ZERO));
        let before_epoch = Instant::new(-1, 500_000_000).unwrap();
        assert_eq!(
            Instant::from_seconds(0).duration_since(before_epoch),
            Some(Duration::from_millis(500))
        );
        assert_eq!(
            Instant::from_seconds(i64::MAX).duration_since(Instant::from_seconds(i64::MIN)),
            Some(Duration::from_secs(u64::MAX))
        );
    }

    #[test]
    fn instant_duration_since_a_later_instant_is_none() {
        let earlier = Instant::new(JAN_15_2027, 900_000_000).unwrap();
        let later = Instant::new(JAN_15_2027, 900_000_001).unwrap();
        assert_eq!(earlier.duration_since(later), None);
        assert_eq!(
            Instant::new(i64::MIN, 0)
                .unwrap()
                .duration_since(Instant::from_seconds(0)),
            None
        );
    }

    #[test]
    fn format_time_writes_utc_with_the_full_fraction() {
        let t = UNIX_EPOCH + Duration::from_secs(JAN_15_2027 as u64);
        assert_eq!(format_time(t), "2027-01-15T00:00:00Z");
        assert_eq!(
            format_time(t + Duration::from_nanos(120_000_000)),
            "2027-01-15T00:00:00.12Z"
        );
        assert_eq!(
            format_time(t + Duration::from_nanos(100)),
            "2027-01-15T00:00:00.0000001Z"
        );
        // All nine digits where `SystemTime` resolves nanoseconds (not on
        // Windows, which resolves 100 ns).
        if smallest_step_after(t) == Duration::from_nanos(1) {
            assert_eq!(
                format_time(t + Duration::from_nanos(1)),
                "2027-01-15T00:00:00.000000001Z"
            );
        }
        assert_eq!(
            format_time(UNIX_EPOCH - Duration::from_millis(500)),
            "1969-12-31T23:59:59.5Z"
        );
    }

    #[test]
    fn parse_time_reads_whole_utc_seconds() {
        assert_eq!(
            parse_time("2027-01-15T00:00:00Z"),
            Some(UNIX_EPOCH + Duration::from_secs(JAN_15_2027 as u64))
        );
        assert_eq!(
            parse_time("2028-02-29T23:59:59Z").map(format_time),
            Some("2028-02-29T23:59:59Z".to_string())
        );
    }

    #[test]
    fn parse_time_refuses_other_forms_and_invalid_dates() {
        for text in [
            "2027-01-15T00:00:00",
            "2027-01-15T00:00:00+01:00",
            "2027-01-15T00:00:00.5Z",
            "2027-01-15 00:00:00Z",
            "2027-1-15T00:00:00Z ",
            "2027-02-29T00:00:00Z",
            "2027-13-01T00:00:00Z",
            "2027-01-15T24:00:00Z",
            "+027-01-15T00:00:00Z",
            "",
        ] {
            assert_eq!(parse_time(text), None, "{text}");
        }
    }
}
