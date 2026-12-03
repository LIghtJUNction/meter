use serde::{Deserialize, Serialize};

pub const FREE_MONTHLY_TRAFFIC_BYTES: u64 = 1_000_000_000;

/// Monthly gifts selected only from a durable server-side account record.
/// Both defaults preserve the pre-configuration one-GB allowance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MonthlyTrafficAllowances {
    pub free_user_bytes: u64,
    pub paid_user_bytes: u64,
}
impl Default for MonthlyTrafficAllowances {
    fn default() -> Self {
        Self {
            free_user_bytes: FREE_MONTHLY_TRAFFIC_BYTES,
            paid_user_bytes: FREE_MONTHLY_TRAFFIC_BYTES,
        }
    }
}
impl MonthlyTrafficAllowances {
    pub(crate) fn budget(self, has_recharged: bool, unlimited: bool) -> TrafficBudget {
        TrafficBudget {
            free_bytes: if has_recharged {
                self.paid_user_bytes
            } else {
                self.free_user_bytes
            },
            unlimited,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct TrafficBudget {
    pub free_bytes: u64,
    pub unlimited: bool,
}
// Existing journal fixtures use the old one-GB policy explicitly; production
// callers must provide the selected account budget.
#[cfg(test)]
impl From<bool> for TrafficBudget {
    fn from(unlimited: bool) -> Self {
        MonthlyTrafficAllowances::default().budget(false, unlimited)
    }
}

/// Server-authoritative monthly allowance. A missing limit means an administrator
/// explicitly named by ManagementPolicy, never a role supplied by a client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficQuota {
    pub period: String,
    pub utc_offset_minutes: i32,
    pub free_bytes: u64,
    pub paid_bytes: u64,
    pub used_bytes: u64,
    /// Relay payload bytes sent by the authenticated controller this month.
    #[serde(default)]
    pub uploaded_bytes: u64,
    /// Relay payload bytes returned to the authenticated controller this month.
    #[serde(default)]
    pub downloaded_bytes: u64,
    /// Charges imported from journals that did not record a traffic direction.
    #[serde(default)]
    pub legacy_used_bytes: u64,
    pub limit_bytes: Option<u64>,
    pub remaining_bytes: Option<u64>,
    /// First instant of the next calendar month at the configured server offset.
    /// Older server responses omit this field.
    #[serde(default)]
    pub reset_at: Option<u64>,
}

impl TrafficQuota {
    pub(crate) fn new(
        period: String,
        utc_offset_minutes: i32,
        used_bytes: u64,
        paid_bytes: u64,
        budget: TrafficBudget,
    ) -> Self {
        let limit = budget.free_bytes.saturating_add(paid_bytes);
        let reset_at = traffic_reset_at(&period, utc_offset_minutes);
        Self {
            period,
            utc_offset_minutes,
            free_bytes: budget.free_bytes,
            paid_bytes,
            used_bytes,
            uploaded_bytes: 0,
            downloaded_bytes: 0,
            legacy_used_bytes: used_bytes,
            limit_bytes: (!budget.unlimited).then_some(limit),
            remaining_bytes: (!budget.unlimited).then_some(limit.saturating_sub(used_bytes)),
            reset_at,
        }
    }
}

/// A direction is relative to the authenticated controller, not the device.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TrafficFrame {
    pub uploaded: bool,
    pub bytes: u64,
}

pub fn valid_traffic_utc_offset(minutes: i32) -> bool {
    (-12 * 60..=14 * 60).contains(&minutes)
}

pub(crate) fn valid_traffic_period(period: &str) -> bool {
    period.is_ascii()
        && period.len() == 7
        && period.as_bytes()[4] == b'-'
        && period[..4].bytes().all(|b| b.is_ascii_digit())
        && period[5..].bytes().all(|b| b.is_ascii_digit())
        && period[..4]
            .parse::<u32>()
            .is_ok_and(|year| (1..=9999).contains(&year))
        && period[5..]
            .parse::<u32>()
            .is_ok_and(|month| (1..=12).contains(&month))
}

/// End of a Gregorian calendar month in a fixed UTC offset.
pub fn traffic_reset_at(period: &str, utc_offset_minutes: i32) -> Option<u64> {
    if !valid_traffic_period(period) || !valid_traffic_utc_offset(utc_offset_minutes) {
        return None;
    }
    let year = period[..4].parse::<i64>().ok()?;
    let month = period[5..].parse::<i64>().ok()?;
    let (year, month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    let year = year - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month_from_march = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * month_from_march + 2) / 5;
    let days = era * 146_097 + year_of_era * 365 + year_of_era / 4 - year_of_era / 100
        + day_of_year
        - 719_468;
    u64::try_from(days * 86_400 - i64::from(utc_offset_minutes) * 60).ok()
}
