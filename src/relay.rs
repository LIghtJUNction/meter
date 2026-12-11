//! Resolve the instance policy before opening any account or traffic files.
use std::{collections::BTreeSet, sync::Arc};

use axum::{Json, Router, extract::State, routing::get};
use serde::{Deserialize, Serialize};

use crate::{App, Config, Result, oidc};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Billing {
    Free,
    Quota,
    Prepaid,
    Wallet,
}

impl Billing {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Free => "完全免费",
            Self::Quota => "每月配额",
            Self::Prepaid => "预付流量",
            Self::Wallet => "钱包按量扣费",
        }
    }

    pub(super) fn local_quota(self) -> bool {
        matches!(self, Self::Quota | Self::Prepaid)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OidcAdmin {
    issuer: String,
    subject: String,
}

pub(super) struct Policy {
    pub billing: Billing,
    pub oidc_admins: BTreeSet<String>,
}

impl Policy {
    pub(super) fn resolve(settings: &Config) -> Result<Self> {
        let inferred = match (settings.commerce.enabled, settings.lmm_wallet.is_some()) {
            (true, true) => return Err("configure just one billing provider".into()),
            (true, false) => Billing::Prepaid,
            (false, true) => Billing::Wallet,
            (false, false) => Billing::Quota,
        };
        let billing = settings.billing_mode.unwrap_or(inferred);
        if billing != inferred && !(billing == Billing::Free && inferred == Billing::Quota) {
            return Err("billing_mode conflicts with commerce.enabled or lmm_wallet".into());
        }
        let mut oidc_admins = BTreeSet::new();
        for admin in &settings.admin_oidc {
            let Some(frontend) = &settings.publisher_frontend else {
                return Err("admin_oidc requires a hosted OpenID Connect provider".into());
            };
            if frontend.origin != settings.public_url || admin.issuer != frontend.oidc.issuer {
                return Err("admin_oidc requires the hosted relay's exact issuer".into());
            }
            oidc_admins.insert(oidc::account_key(&admin.issuer, &admin.subject)?);
        }
        Ok(Self {
            billing,
            oidc_admins,
        })
    }
}

impl App {
    pub(super) fn hosted_admin(&self) -> bool {
        self.publisher_frontend
            .as_ref()
            .is_some_and(|site| site.hosts_mcp(self))
    }

    pub(super) fn admin_path(&self) -> &'static str {
        if self.hosted_admin() {
            "/ssmcp/oauth/admin"
        } else {
            "/account/admin"
        }
    }
}

pub(super) fn routes(app: &App) -> Router<Arc<App>> {
    let path = format!("{}/oauth/relay/v1", app.settings.oauth_issuer_path);
    Router::new().route(&path, get(capabilities))
}

// Discovery is public. Never serialize Config, account identities or an update target here.
async fn capabilities(State(app): State<Arc<App>>) -> Json<serde_json::Value> {
    let mut features = vec!["accounts", "announcements", "agents", "skills"];
    if app.policy.billing.local_quota() {
        features.push("quota");
    }
    Json(serde_json::json!({
        "schema_version": 1,
        "runtime": "native",
        "resource": format!("{}/mcp", app.settings.public_url),
        "billing_mode": app.policy.billing,
        "admin_path": app.admin_path(),
        "context_path": crate::context::endpoint(&app),
        "capabilities": features,
    }))
}
