//! Account views for independently consented management grants. Bearer verification and
//! issuer-specific administrator eligibility are determined before entering this module.
use axum::{Json, http::StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

use crate::{
    App, Problem,
    commerce::{self, store::OrderState},
    relay::Billing,
};

const BUSY: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const DENIED: StatusCode = StatusCode::FORBIDDEN;

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Rename {
        username: String,
    },
    Announcement {
        text: String,
    },
    Ban {
        subject: String,
        banned: bool,
    },
    Quota {
        subject: String,
        bytes: u64,
    },
    QuotaAdjust {
        subject: String,
        period: String,
        request_id: String,
        mode: crate::traffic::QuotaMode,
        bytes: u64,
    },
    Purchase {
        nonce: String,
        period: String,
        quantity: u64,
        confirmed: bool,
        price_per_gb_minor: u64,
        currency: String,
        currency_decimals: u8,
    },
    Checkout {
        id: String,
    },
}

#[derive(Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct UsernamePolicy {
    enabled: bool,
    pub(super) min: usize,
    pub(super) max: usize,
}

impl Default for UsernamePolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            min: 3,
            max: 32,
        }
    }
}

impl UsernamePolicy {
    pub(super) fn enabled(self) -> bool {
        self.enabled && (3..=32).contains(&self.min) && (self.min..=32).contains(&self.max)
    }

    pub(crate) fn accepts(self, name: &str) -> bool {
        self.enabled()
            && (self.min..=self.max).contains(&name.len())
            && crate::username::normalize(name).is_ok()
    }
}

fn status(error: commerce::Error) -> StatusCode {
    crate::failure(error).status()
}

fn problem(error: Problem) -> StatusCode {
    match error {
        Problem::NameTaken | Problem::RenameLimit | Problem::Limit => StatusCode::CONFLICT,
        Problem::Invalid => StatusCode::BAD_REQUEST,
        _ => BUSY,
    }
}

fn configured_ban(app: &App, subject: &str) -> bool {
    subject
        .parse()
        .is_ok_and(|n| app.settings.banned_github_ids.contains(&n))
}

// Produce six calendar months in ascending order, independent of timezone and month length.
// The period is always derived from the relay's configured UTC offset.
fn months(period: &str) -> Option<Vec<String>> {
    let (year, month) = period.split_once('-')?;
    let month = month.parse::<u32>().ok().filter(|m| (1..=12).contains(m))?;
    let last = year
        .parse::<u32>()
        .ok()?
        .checked_mul(12)?
        .checked_add(month - 1)?;
    Some(
        (last.checked_sub(5)?..=last)
            .map(|n| format!("{:04}-{:02}", n / 12, n % 12 + 1))
            .collect(),
    )
}

fn overview(
    app: &App,
    subject: &str,
    name: &str,
    admin: bool,
    period: &str,
) -> Result<Value, StatusCode> {
    let db = app.directory.lock().map_err(|_| BUSY)?;
    if !db.allowed(subject) {
        return Err(DENIED);
    }
    let policy = app.settings.mobile_username_policy;
    // A verified OIDC handle belongs to the upstream directory.
    let rename = policy.enabled() && !app.hosted_admin() && !subject.starts_with("oidc-");
    let mut data = json!({
        "account": name,
        "announcement": db.announcement(),
        "admin": admin,
        "can_announce": admin,
        "can_rename": rename,
        "username_policy": {
            "min": policy.min,
            "max": policy.max,
            "monthly_limit": 1
        }
    });
    let offset = app.settings.commerce.utc_offset_minutes;
    let billing = app.policy.billing;
    let ledger = if billing.local_quota() {
        Some(app.traffic.lock().map_err(|_| BUSY)?)
    } else {
        None
    };
    if let Some(ledger) = &ledger {
        let read = |month: &str| {
            ledger
                .snapshot(subject, month, offset, app.budget(subject))
                .map_err(problem)
        };
        let usage = read(period)?;
        let history = months(period)
            .ok_or(BUSY)?
            .into_iter()
            .map(|p| read(&p).map(|q| json!({"period": p, "used_bytes": q.used_bytes})))
            .collect::<Result<Vec<_>, _>>()?;
        data["traffic"] = json!({
            "mode": billing,
            "period": period,
            "used_bytes": usage.used_bytes,
            "remaining_bytes": usage.remaining_bytes,
            "limit_bytes": usage.limit_bytes,
            "uploaded_bytes": usage.uploaded_bytes,
            "downloaded_bytes": usage.downloaded_bytes,
            "legacy_used_bytes": usage.legacy_used_bytes,
            "history": history,
        });
    } else if billing == Billing::Wallet {
        // The upstream ledger does not expose historical usage here.
        data["traffic"] = json!({"mode": billing});
    }
    if admin {
        let mut users = Vec::new();
        for (id, account) in db.accounts().iter().take(1000) {
            let remaining = if let Some(ledger) = &ledger {
                ledger
                    .snapshot(id, period, offset, app.budget(id))
                    .map_err(problem)?
                    .remaining_bytes
            } else {
                None
            };
            let global_ban = configured_ban(app, id);
            users.push(json!({
                "id": id,
                "name": account.name(),
                "admin": app.is_admin(id),
                "banned": account.banned || global_ban,
                "can_ban": !app.is_admin(id) && !global_ban,
                "can_quota": remaining.is_some(),
                "remaining_bytes": remaining,
            }));
        }
        data["users"] = json!(users);
        data["users_total"] = json!(db.accounts().len());
    }
    Ok(data)
}

async fn sales(
    app: &App,
    subject: &str,
    period: &str,
    end: u64,
    data: &mut Value,
) -> Result<(), StatusCode> {
    let Some(billing) = &app.commerce else {
        return Ok(());
    };
    let config = &billing.config;
    let capacity = config.monthly_sellable_gb;
    let owner = subject.to_owned();
    let month = period.to_owned();
    let (stock, orders) = billing
        .storage(move |db| Ok((db.available_gb(&month, capacity)?, db.list(&owner)?)))
        .await
        .map_err(status)?;
    let now = commerce::now();
    let traffic = &mut data["traffic"];
    let pending = orders
        .iter()
        .any(|o| o.period == period && o.state == OrderState::Reserved);
    if !pending
        && app.can_purchase_traffic(subject)
        && end.saturating_sub(now) >= commerce::CHECKOUT_SECONDS + 60
        && let Some((min, max)) = config.quantity_range(stock)
    {
        traffic["offer"] = json!({
            "nonce": crate::random().map_err(|_| BUSY)?,
            "min_gb": min,
            "max_gb": max,
            "price_per_gb_minor": config.price_per_gb_minor,
            "currency": config.currency,
            "currency_decimals": config.currency_decimals,
            "expiry": commerce::expiry_label(end, config.utc_offset_minutes).map_err(status)?,
        });
    }
    // Explicit fields only. Never expose payment gateway IDs, client nonces or session data.
    traffic["orders"] = Value::Array(orders.into_iter().map(|o| json!({
        "id": o.id, "period": o.period, "state": o.state,
        "quantity_gb": o.quantity_gb, "base_minor": o.base_minor,
        "currency": o.currency, "currency_decimals": o.currency_decimals,
        "checkout_deadline": o.checkout_deadline,
        "can_checkout": o.state == OrderState::Reserved && o.period == period && now < o.checkout_deadline,
    })).collect());
    Ok(())
}

pub(crate) async fn account(
    app: Arc<App>,
    subject: String,
    account: String,
    input: Option<Value>,
    admin: bool,
) -> Result<Json<Value>, StatusCode> {
    if !app.allowed(&subject) {
        return Err(DENIED);
    }
    let admin = admin && app.is_admin(&subject);
    let Some(input) = input else {
        let (period, end) = app.period().map_err(status)?;
        let mut data = overview(&app, &subject, &account, admin, &period)?;
        sales(&app, &subject, &period, end, &mut data).await?;
        return Ok(Json(data));
    };
    let action: Action = serde_json::from_value(input).map_err(|_| StatusCode::BAD_REQUEST)?;
    match action {
        Action::Rename { username } => {
            if app.hosted_admin()
                || subject.starts_with("oidc-")
                || !app.settings.mobile_username_policy.enabled()
            {
                return Err(DENIED);
            }
            if !app.settings.mobile_username_policy.accepts(&username) {
                return Err(StatusCode::BAD_REQUEST);
            }
            let period = commerce::month(commerce::now(), 0).map_err(status)?.0;
            let actor = subject.clone();
            super::mutate(app, subject, move |db| {
                db.rename(&actor, &username, &period)
            })
            .await
            .map_err(problem)?;
        }
        Action::Announcement { text } if admin => {
            let actor = subject.clone();
            super::mutate(app, subject, move |db| db.admin_notice(&actor, &text))
                .await
                .map_err(problem)?;
        }
        Action::Ban {
            subject: target,
            banned,
        } if admin => {
            if app.is_admin(&target) || configured_ban(&app, &target) {
                return Err(DENIED);
            }
            let actor = subject.clone();
            super::mutate(app, subject, move |db| {
                if !db.accounts().contains_key(&target) {
                    return Err(Problem::Invalid);
                }
                db.admin_ban(&actor, &target, banned)
            })
            .await
            .map_err(problem)?;
        }
        Action::Quota {
            subject: target,
            bytes,
        } if admin && app.policy.billing.local_quota() && !app.settings.system_resources_v1 => {
            super::set_legacy_quota(app, subject, target, bytes)
                .await
                .map_err(problem)?;
        }
        Action::Quota {
            subject: target,
            bytes,
        } if admin && app.policy.billing.local_quota() => {
            let (period, _) = app.period().map_err(status)?;
            let id = crate::random().map_err(|_| BUSY)?;
            super::adjust_quota(
                app,
                subject,
                target,
                period,
                id,
                crate::traffic::QuotaMode::Set,
                bytes,
            )
            .await
            .map_err(problem)?;
        }
        Action::QuotaAdjust {
            subject: target,
            period,
            request_id,
            mode,
            bytes,
        } if admin && app.policy.billing.local_quota() && app.settings.system_resources_v1 => {
            let receipt = super::adjust_quota(
                app,
                subject,
                target,
                period,
                request_id.clone(),
                mode,
                bytes,
            )
            .await
            .map_err(problem)?;
            return Ok(Json(
                json!({"ok":true,"request_id":request_id,"receipt":receipt}),
            ));
        }
        Action::Purchase {
            nonce,
            period,
            quantity,
            confirmed,
            price_per_gb_minor,
            currency,
            currency_decimals,
        } if confirmed && app.can_purchase_traffic(&subject) => {
            let billing = app.commerce.as_ref().ok_or(DENIED)?;
            let terms = &billing.config;
            if app.period().map_err(status)?.0 != period
                || terms.currency != currency
                || terms.currency_decimals != currency_decimals
                || terms.price_per_gb_minor != Some(price_per_gb_minor)
            {
                return Err(StatusCode::CONFLICT);
            }
            let order = billing
                .reserve(subject, nonce, quantity)
                .await
                .map_err(status)?;
            return Ok(Json(json!({"ok": true, "id": order.id})));
        }
        Action::Checkout { id } => {
            let billing = app.commerce.as_ref().ok_or(DENIED)?;
            let order = billing
                .storage(move |db| db.owned(&subject, &id))
                .await
                .map_err(status)?;
            let url = billing
                .checkout(order, &app.settings.public_url)
                .await
                .map_err(status)?;
            return Ok(Json(json!({"ok": true, "checkout_url": url})));
        }
        _ => return Err(DENIED),
    }
    Ok(Json(json!({"ok": true})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calendar_history_crosses_year_without_duplicate_months() {
        assert_eq!(
            months("2026-01").unwrap(),
            [
                "2025-08", "2025-09", "2025-10", "2025-11", "2025-12", "2026-01"
            ]
        );
        assert!(months("2026-00").is_none());
        assert!(months("2026-13").is_none());
    }

    #[test]
    fn policy_narrows_server_rules_and_rejects_ambiguous_operations() {
        let p: UsernamePolicy = serde_json::from_value(json!({"min": 5})).unwrap();
        assert!(p.accepts("alice"));
        assert!(!p.accepts("user"));
        assert!(!p.accepts("root-"));
        assert!(!p.accepts("alex"));
        assert!(
            !UsernamePolicy {
                enabled: false,
                ..p
            }
            .accepts("alice")
        );
        assert!(
            serde_json::from_value::<Action>(
                json!({"action":"rename","username":"alice","admin":true})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<Action>(
                json!({"action":"purchase","quantity":1,"confirmed":true})
            )
            .is_err()
        );
    }
}
