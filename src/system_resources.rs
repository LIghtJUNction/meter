//! Instance-owned virtual resources; no publisher, filesystem, or executable dispatch.
use crate::App;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub(super) const PUBLIC: &str = "/_users/public";
pub(super) const ADMIN: &str = "/_admin";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    verb: String,
    #[serde(default)]
    args: Option<Value>,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum AdminPreview {
    Announcement {
        text: String,
    },
    Ban {
        subject: String,
        banned: bool,
    },
    QuotaAdjust {
        subject: String,
        period: String,
        request_id: String,
        mode: crate::traffic::QuotaMode,
        bytes: u64,
    },
}

impl AdminPreview {
    fn validate(&self, app: &App) -> bool {
        match self {
            Self::Announcement { text } => {
                text.chars().count() <= 2048
                    && !text
                        .chars()
                        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
            }
            Self::Ban { subject, .. } => {
                crate::commerce::valid_subject(subject) && !app.is_admin(subject)
            }
            Self::QuotaAdjust {
                subject,
                period,
                request_id,
                ..
            } => {
                app.policy.billing.local_quota()
                    && crate::commerce::valid_subject(subject)
                    && crate::user_policy::valid_traffic_period(period)
                    && (16..=128).contains(&request_id.len())
                    && request_id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            }
        }
    }
}

fn node(name: &str, path: &str, kind: &str, mode: &str) -> Value {
    json!({"name":name,"path":path,"kind":kind,"mode":mode})
}

fn admin_role(app: &App, actor: &str) -> bool {
    if app.hosted_admin() {
        app.policy.oidc_admins.contains(actor)
    } else {
        app.is_admin(actor) && actor.parse::<u64>().is_ok()
    }
}

pub(super) fn admin_available(app: &App, actor: &str) -> bool {
    app.allowed(actor) && admin_role(app, actor)
}

pub(super) fn dispatch(
    app: &App,
    actor: &str,
    path: &str,
    input: Value,
) -> Result<Value, StatusCode> {
    if !app.allowed(actor) {
        return Err(StatusCode::FORBIDDEN);
    }
    let req: Request = serde_json::from_value(input).map_err(|_| StatusCode::BAD_REQUEST)?;
    let read_only = matches!(req.verb.as_str(), "ls" | "stat" | "read");
    let args = req.args.unwrap_or_else(|| json!({}));
    if !args.is_object() {
        return Err(StatusCode::BAD_REQUEST);
    }
    if path == PUBLIC || path.starts_with("/_users/public/") {
        if !args.as_object().is_some_and(|a| a.is_empty()) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let db = app
            .directory
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if db.public_name_conflict() {
            return Err(StatusCode::CONFLICT);
        }
        return match (path, req.verb.as_str()) {
            (PUBLIC, "stat") => Ok(node("public", PUBLIC, "directory", "0555")),
            (PUBLIC, "ls") => Ok(
                json!({"name":"public","path":PUBLIC,"kind":"directory","mode":"0555","entries":[
                    node("announcement","/_users/public/announcement","file","0444"),
                    node("health","/_users/public/health","file","0555")
                ]}),
            ),
            ("/_users/public/announcement", "stat" | "ls") => {
                let mut item = node("announcement", path, "file", "0444");
                item["size"] = json!(db.announcement().len());
                if req.verb == "ls" {
                    item["entries"] = json!([item.clone()]);
                }
                Ok(item)
            }
            ("/_users/public/announcement", "read") => {
                Ok(json!({"path":path,"text":db.announcement(),"kind":"file","mode":"0444"}))
            }
            ("/_users/public/health", "stat" | "ls") => Ok(node("health", path, "file", "0555")),
            ("/_users/public/health", "read") => Ok(
                json!({"path":path,"text":"{}","inputSchema":{"type":"object","properties":{},"additionalProperties":false},"description":"Public Meter service version and availability."}),
            ),
            ("/_users/public/health", "exec") => {
                Ok(json!({"status":"ok","service":"meter","version":env!("CARGO_PKG_VERSION")}))
            }
            _ if !read_only && req.verb != "exec" => Err(StatusCode::FORBIDDEN),
            _ => Err(StatusCode::NOT_FOUND),
        };
    }
    if path == ADMIN || path.starts_with("/_admin/") {
        if !admin_available(app, actor) {
            return Err(StatusCode::FORBIDDEN);
        }
        if (path != "/_admin/manage" || req.verb != "exec")
            && !args.as_object().is_some_and(|a| a.is_empty())
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        return match (path, req.verb.as_str()) {
            (ADMIN, "stat") => Ok(node("_admin", ADMIN, "directory", "0555")),
            (ADMIN, "ls") => Ok(
                json!({"name":"_admin","path":ADMIN,"kind":"directory","mode":"0555","entries":[node("manage","/_admin/manage","file","0555")]}),
            ),
            ("/_admin/manage", "stat" | "ls") => Ok(node("manage", path, "file", "0555")),
            ("/_admin/manage", "read" | "exec") => {
                let preview =
                    if req.verb == "exec" && !args.as_object().is_some_and(|a| a.is_empty()) {
                        let preview: AdminPreview =
                            serde_json::from_value(args).map_err(|_| StatusCode::BAD_REQUEST)?;
                        if !preview.validate(app) {
                            return Err(StatusCode::BAD_REQUEST);
                        }
                        Some(preview)
                    } else {
                        None
                    };
                Ok(json!({
                    "status":"management_authorization_required",
                    "management_url":format!("{}{}",app.settings.public_url,app.admin_path()),
                    "operations":["announcement","ban","quota_adjust"],
                    "inputSchema":{"oneOf":[
                        {"type":"object","properties":{},"additionalProperties":false},
                        {"type":"object","properties":{"action":{"const":"announcement"},"text":{"type":"string","maxLength":2048}},"required":["action","text"],"additionalProperties":false},
                        {"type":"object","properties":{"action":{"const":"ban"},"subject":{"type":"string"},"banned":{"type":"boolean"}},"required":["action","subject","banned"],"additionalProperties":false},
                        {"type":"object","properties":{"action":{"const":"quota_adjust"},"subject":{"type":"string"},"period":{"type":"string","pattern":"^[0-9]{4}-[0-9]{2}$"},"request_id":{"type":"string","pattern":"^[A-Za-z0-9_-]{16,128}$"},"mode":{"enum":["add","subtract","set"]},"bytes":{"type":"integer","minimum":0}},"required":["action","subject","period","request_id","mode","bytes"],"additionalProperties":false}
                    ]},
                    "preview":preview,
                    "quota_available":app.policy.billing.local_quota(),
                    "message":"Use the separately authorized account-management or administrator browser session. An ordinary MCP bearer cannot change account state."
                }))
            }
            _ if !read_only => Err(StatusCode::FORBIDDEN),
            _ => Err(StatusCode::NOT_FOUND),
        };
    }
    Err(StatusCode::NOT_FOUND)
}
