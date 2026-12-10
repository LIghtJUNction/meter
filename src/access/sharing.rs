//! Live native shares never store an account credential.
use super::*;
use serde::Serialize;
type Http<T> = std::result::Result<T, StatusCode>;
const MISSING: StatusCode = StatusCode::NOT_FOUND;
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const BUSY: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Export {
    pub root: Resource,
    pub directory: bool,
    visibility: String,
    recipient: Option<String>,
    pub subject: Option<String>,
    expires: u64,
}
fn component(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('.')
        && !s.contains(['/', '\\'])
        && !s.chars().any(char::is_control)
}
fn safe(path: &str) -> bool {
    !path.starts_with("/_")
        && path
            .strip_prefix('/')
            .is_some_and(|p| p.split('/').all(component))
}
impl Export {
    pub(super) fn valid(&self) -> bool {
        safe(&self.root.path)
            && match self.visibility.as_str() {
                "public" | "unlisted" => self.subject.is_none() && self.recipient.is_none(),
                "restricted" => self
                    .subject
                    .as_deref()
                    .and_then(|s| s.split_once('@'))
                    .is_some_and(|(id, site)| {
                        crate::commerce::valid_subject(id)
                            && !site.is_empty()
                            && self
                                .recipient
                                .as_deref()
                                .and_then(|name| name.split_once('@'))
                                .is_some_and(|(_, domain)| domain == site)
                    }),
                _ => false,
            }
    }
    pub(super) fn active(&self) -> bool {
        self.expires == 0 || now() < self.expires
    }
    fn name(&self) -> &str {
        self.root.path.rsplit('/').next().unwrap_or_default()
    }
}
fn url(app: &App, id: &str) -> String {
    format!("{}/mcp/_shares/{id}", app.settings.public_url)
}
fn authority(app: &App) -> &str {
    app.settings.public_url.trim_start_matches("https://")
}

pub(super) fn external(spec: &ActionSpec) -> bool {
    spec.visibility.is_some()
        || spec.share_id.is_some()
        || spec.kind == "revoke_link"
        || spec.user.as_deref().is_some_and(|s| s.contains('@'))
}

pub(super) async fn prepare(app: &App, actor: &str, mut spec: ActionSpec) -> Http<ActionSpec> {
    let remote = spec.user.as_deref().filter(|name| name.contains('@'));
    if spec.group.is_some()
        || spec.mode.is_some()
        || spec.visible.is_some()
        || spec.question.is_some()
        || !spec.choices.is_empty()
    {
        return Err(BAD);
    }
    match spec.kind.as_str() {
        "grant" if spec.share_id.is_none() => {
            if let Some(name) = remote {
                if spec.visibility.is_some()
                    || !matches!(spec.permissions.as_deref(), Some("r--" | "r-x"))
                {
                    return Err(BAD);
                }
                spec.remote_id = Some(peer::resolve(app, actor, name).await?);
                spec.visibility = Some("restricted".into());
            } else if spec.user.is_some()
                || !matches!(spec.visibility.as_deref(), Some("public" | "unlisted"))
                || spec.permissions.is_some()
            {
                return Err(BAD);
            }
            if spec.expires_in.is_some_and(|s| s > 31_536_000) {
                return Err(BAD);
            }
            spec.expires_in.get_or_insert(86_400);
            spec.kind = "publish".into();
            spec.share_id = Some(crate::random().map_err(|_| BUSY)?);
        }
        "revoke" if remote.is_some() && spec.share_id.is_none() => spec.kind = "revoke_link".into(),
        "revoke_link" if spec.share_id.as_deref().is_some_and(valid_id) && spec.user.is_none() => {}
        _ => return Err(BAD),
    }
    Ok(spec)
}
fn export(spec: &ActionSpec, root: &Resource) -> Export {
    let life = spec.expires_in.unwrap_or(86400);
    Export {
        root: root.clone(),
        directory: spec.directory.unwrap_or(false),
        visibility: spec.visibility.clone().unwrap_or_default(),
        recipient: spec.user.clone(),
        subject: spec.remote_id.clone(),
        expires: if life == 0 { 0 } else { now() + life },
    }
}
pub(super) fn pending(state: &State, root: &Resource, spec: &mut ActionSpec) -> Result<()> {
    if spec.kind == "revoke_link" {
        let mut matching = state.store.exports().iter().filter(|(id, link)| {
            link.root == *root
                && match &spec.share_id {
                    Some(key) => key == *id,
                    None => spec.user.is_some() && link.recipient == spec.user,
                }
        });
        let (id, link) = matching.next().ok_or("share not found")?;
        if matching.next().is_some() {
            return Err("multiple shares, specify share_id".into());
        }
        spec.share_id = Some(id.clone());
        spec.user = link.recipient.clone();
        spec.visibility = Some(link.visibility.clone());
        return Ok(());
    }
    let link = export(spec, root);
    if !link.valid()
        || spec.share_id.is_none()
        || spec.directory.is_none()
        || (link.subject.is_some()
            && spec.permissions.as_deref() != Some(if link.directory { "r-x" } else { "r--" }))
        || !state.store.export_allowed(&link, root, link.directory)
    {
        return Err("invalid share".into());
    }
    Ok(())
}
pub(super) fn apply(state: &mut State, a: &Action) -> Result<()> {
    let link = (a.spec.kind == "publish").then(|| export(&a.spec, &a.resource));
    state.store.change_export(
        &a.requester,
        &a.resource,
        a.revision,
        a.spec.share_id.as_deref().ok_or("missing id")?,
        link,
    )
}

pub(super) fn describe(spec: &ActionSpec) -> String {
    match spec.visibility.as_deref() {
        Some("public") => "公开展示，任何人可在本站公开目录发现并下载".to_owned(),
        Some("unlisted") => "仅凭链接访问，持有链接的任何人均可下载".to_owned(),
        _ => format!(
            "跨站只读共享给 {}",
            spec.user.as_deref().unwrap_or_default()
        ),
    }
}
pub(super) fn result(app: &App, a: &Action, mut reply: Value) -> Value {
    if a.spec.kind == "publish"
        && matches!(a.status, Outcome::Approved(_))
        && let Some(id) = &a.spec.share_id
    {
        reply["share_id"] = json!(id);
        if a.spec.remote_id.is_none() {
            reply["url"] = json!(url(app, id));
        } else {
            reply["path"] = json!(format!(
                "/_users/{}@{}/~{}{}",
                a.owner_name,
                authority(app),
                a.resource.device,
                a.resource.path
            ));
        }
    }
    reply
}
pub(super) fn confirmation(app: &App, a: &Action) -> String {
    if a.spec.kind != "publish" {
        return String::new();
    }
    if matches!(a.status, Outcome::Approved(_)) {
        let v = result(app, a, json!({}));
        if let Some(address) = v["url"].as_str() {
            return format!(
                "<p>下载链接</p><a href=\"{0}\"><code>{0}</code></a>",
                escape(address)
            );
        }
        return format!(
            "<p>对方可在自己的中继读取</p><code>{}</code>",
            escape(v["path"].as_str().unwrap_or_default())
        );
    }
    let expiry = match a.spec.expires_in {
        Some(0) => "直到你撤销".into(),
        n => format!("批准后 {} 秒", n.unwrap_or(86400)),
    };
    let scope = if a.spec.directory == Some(true) {
        "整个目录，包括今后新增的可读文件。"
    } else {
        "仅此路径的单个文件，替换后会提供新内容。"
    };
    let identity = a
        .spec
        .remote_id
        .as_deref()
        .map(|v| format!("<p>接收账号 ID <code>{}</code></p>", escape(v)))
        .unwrap_or_default();
    format!(
        "{identity}<p>{scope}有效期为{expiry}。设备需在线，下载流量计入你的账户。撤销不能收回已下载的副本。</p>"
    )
}

pub(super) fn controls(app: &App, root: &Resource, start: &str, body: &mut String) {
    if !safe(&root.path) {
        return;
    }
    let _ = write!(
        body,
        r#"<section><h2>分享链接</h2>{start}<input type="hidden" name="kind" value="grant"><label>访问范围<select name="visibility"><option value="unlisted">获得链接的人</option><option value="public">所有人，在公开目录展示</option></select></label><label>内容<select name="directory"><option value="false">单个文件</option><option value="true">整个目录及今后新增的文件</option></select></label><label>有效期<select name="expires_in"><option value="86400">1 天</option><option value="604800">7 天</option><option value="2592000">30 天</option><option value="0">直到撤销</option></select></label><p>仅供下载。设备须在线。隐藏文件、程序、工具和上锁的内容不可访问。</p><button>检查分享范围</button></form>"#
    );
    if let Ok(state) = app.access.lock() {
        for (id, link) in state
            .store
            .exports()
            .iter()
            .filter(|(_, l)| l.root == *root && l.active())
        {
            let desc = if let Some(name) = &link.recipient {
                format!("跨站只读 · {}", escape(name))
            } else {
                let title = if link.visibility == "public" {
                    "公开"
                } else {
                    "凭链接访问"
                };
                format!(
                    "{title} · <a href=\"{0}\"><code>{0}</code></a>",
                    escape(&url(app, id))
                )
            };
            let _ = write!(
                body,
                r#"<p>{desc}</p>{start}<input type="hidden" name="share_id" value="{id}"><button name="kind" value="revoke_link">撤销分享</button></form>"#
            );
        }
    }
    body.push_str(r#"<p><a href="/mcp/_shares/">查看公开目录</a></p></section>"#);
}

// Invoked only after internal() authenticated the MCP client and excluded WAG.
pub(super) async fn action(
    app: &App,
    actor: &str,
    q: &AccessRequest,
    spec: ActionSpec,
) -> Http<Value> {
    let (id, name) = owner(app, actor, q.owner.as_deref())?;
    if id != actor {
        return Err(MISSING);
    }
    let resource = Resource {
        owner: id,
        device: q.device.clone().ok_or(BAD)?,
        path: q.path.clone().ok_or(BAD)?,
    };
    let spec = prepare(app, actor, spec).await?;
    let mut state = app.access.lock().map_err(|_| BUSY)?;
    new_action(
        app,
        &mut state,
        actor,
        q.client.as_deref().ok_or(BAD)?,
        resource,
        name,
        spec,
    )
    .map_err(|_| BAD)
}
fn account(app: &App, name: &str) -> Http<String> {
    let directory = app.directory.lock().map_err(|_| BUSY)?;
    directory
        .resolve_name(name)
        .or_else(|| {
            directory
                .accounts()
                .contains_key(name)
                .then(|| name.to_owned())
        })
        .ok_or(MISSING)
}
fn index(app: &App) -> Http<Value> {
    let state = app.access.lock().map_err(|_| BUSY)?;
    let entries: Vec<_> = state
        .store
        .exports()
        .iter()
        .filter(|(_, l)| {
            l.visibility == "public"
                && app.allowed(&l.root.owner)
                && state.store.export_allowed(l, &l.root, l.directory)
        })
        .map(|(id, l)| json!({"id":id,"name":l.name(),"directory":l.directory}))
        .collect();
    Ok(json!({"entries":entries}))
}
fn inbound(app: &App, envelope: Value) -> Http<Value> {
    let (id, _, request) = peer::incoming(app, envelope)?;
    let path = request["path"].as_str().ok_or(BAD)?;
    if let Some(rest) = path.strip_prefix("/_shared/") {
        let state = app.access.lock().map_err(|_| BUSY)?;
        let store = &state.store;
        let visible = |l: &Export| {
            l.subject.as_deref() == Some(&id)
                && l.active()
                && app.allowed(&l.root.owner)
                && store.export_allowed(l, &l.root, l.directory)
        };
        let Some((_, relative)) = rest.split_once('/') else {
            let mut node = json!({"path":path,"kind":"directory","mode":"0500"});
            if request["op"] == "ls" {
                let mut entries = Vec::new();
                for (key, l) in store.exports().iter().filter(|(_, l)| visible(l)) {
                    let owner = app
                        .directory
                        .lock()
                        .map_err(|_| BUSY)?
                        .account(&l.root.owner)
                        .name();
                    let alias = format!("{}~{key}", l.name());
                    entries.push(json!({"path":format!("{path}/{alias}"),"name":alias,"source":format!("/_users/{owner}@{}/~{}{}",authority(app),l.root.device,l.root.path),"kind":if l.directory{"directory"}else{"file"},"mode":if l.directory{"0500"}else{"0400"}}));
                }
                node["entries"] = Value::Array(entries);
            }
            return Ok(json!({"listing":node}));
        };
        let (first, tail) = relative.split_at(relative.find('/').unwrap_or(relative.len()));
        let (name, key) = first.rsplit_once('~').ok_or(MISSING)?;
        let _ = store
            .exports()
            .get(key)
            .filter(|l| visible(l) && l.name() == name)
            .ok_or(MISSING)?;
        return Ok(json!({"id":key,"tail":tail,"request":request,"subject":id}));
    }
    let mut parts = path.strip_prefix("/_users/").ok_or(BAD)?.splitn(3, '/');
    let (name, site) = parts.next().and_then(|s| s.split_once('@')).ok_or(BAD)?;
    if site != authority(app) {
        return Err(MISSING);
    }
    let subject = account(app, name)?;
    if !app.allowed(&subject) {
        return Err(MISSING);
    }
    let state = app.access.lock().map_err(|_| BUSY)?;
    if request["op"] == "resolve" {
        if name != subject && !state.store.visible(&subject) {
            return Err(MISSING);
        }
        return Ok(json!({"identity":format!("{subject}@{site}")}));
    }
    let device = parts.next().and_then(|s| s.strip_prefix('~')).ok_or(BAD)?;
    let target = Resource {
        owner: subject,
        device: device.into(),
        path: format!("/{}", parts.next().ok_or(BAD)?),
    };
    if !safe(&target.path) {
        return Err(BAD);
    }
    let (key, l) = state
        .store
        .exports()
        .iter()
        .filter(|(_, l)| {
            l.subject.as_deref() == Some(&id)
                && l.active()
                && (state.store.export_allowed(l, &target, true)
                    || state.store.export_allowed(l, &target, false))
        })
        .max_by_key(|(_, l)| l.root.path.len())
        .ok_or(MISSING)?;
    let tail = target.path.strip_prefix(&l.root.path).ok_or(MISSING)?;
    Ok(json!({"id":key,"tail":tail,"request":request,"subject":id}))
}

fn authorize(app: &App, q: &Value) -> Http<(String, Value)> {
    let id = q["id"].as_str().filter(|s| valid_id(s)).ok_or(MISSING)?;
    let state = app.access.lock().map_err(|_| BUSY)?;
    let store = &state.store;
    let link = store.exports().get(id).ok_or(MISSING)?;
    if !link.active()
        || !app.allowed(&link.root.owner)
        || link.subject.as_deref() != q["subject"].as_str()
        || link.subject.as_deref().is_some_and(|s| {
            s.split_once('@')
                .is_none_or(|(_, site)| !peer::configured(site))
        })
    {
        return Err(MISSING);
    }
    let tail = q["tail"].as_str().ok_or(BAD)?;
    if !tail.is_empty() && (!link.directory || !tail.starts_with('/')) {
        return Err(MISSING);
    }
    let target = Resource {
        path: format!("{}{tail}", link.root.path),
        ..link.root.clone()
    };
    if !safe(&target.path) {
        return Err(MISSING);
    }
    let can = |d| store.export_allowed(link, &target, d);
    let allowed = match q["directory"].as_bool() {
        Some(d) => can(d),
        None => can(false) || can(true),
    };
    if !allowed {
        return Err(MISSING);
    }
    let mut names = vec![];
    if let Some(entries) = q["entries"].as_array() {
        if entries.len() > 4096 || !can(true) {
            return Err(BAD);
        }
        for e in entries {
            let Some(n) = e["name"].as_str().filter(|n| component(n)) else {
                continue;
            };
            let child = Resource {
                path: format!("{}/{n}", target.path),
                ..target.clone()
            };
            if store.export_allowed(link, &child, e["kind"] == "directory") {
                names.push(n);
            }
        }
    }
    Ok((
        target.owner.clone(),
        json!({"owner_key":receiver_key(&target.owner),"device":target.device,"path":target.path,"names":names,"root":link.root.path}),
    ))
}

pub(super) async fn internal(
    ExtractState(app): ExtractState<Arc<App>>,
    headers: HeaderMap,
    Json(q): Json<Value>,
) -> Response {
    if !app.verify_meter(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let result = match q["op"].as_str() {
        Some("index") => index(&app),
        Some("incoming") => {
            tokio::task::spawn_blocking(move || inbound(&app, q["envelope"].clone()))
                .await
                .unwrap_or(Err(BUSY))
        }
        Some("check") => match authorize(&app, &q) {
            Err(s) => Err(s),
            Ok((subject, info)) => {
                let bytes = q["bytes"].as_u64().unwrap_or_default();
                if bytes > 0 {
                    let status = crate::reserve_account(
                        app,
                        &subject,
                        crate::Usage {
                            bytes,
                            uploaded: false,
                            username: None,
                        },
                    )
                    .await
                    .status();
                    if !status.is_success() {
                        return status.into_response();
                    }
                }
                Ok(info)
            }
        },
        _ => Err(BAD),
    };
    match result {
        Ok(data) => Json(data).into_response(),
        Err(s) => s.into_response(),
    }
}

pub(super) async fn manage(
    ExtractState(app): ExtractState<Arc<App>>,
    headers: HeaderMap,
) -> Response {
    let base = prefix(&app);
    let Some(actor) = app.subject(&headers) else {
        return login(&app, &format!("{base}/shares"));
    };
    let Ok(csrf) = form_csrf(&app, &headers) else {
        return BUSY.into_response();
    };
    let Ok(state) = app.access.lock() else {
        return BUSY.into_response();
    };
    let mut body = format!(
        r#"<h1>我的分享</h1><p><a href="{}">挂载资源</a> · <a href="{}?path=%2F_shared">收到的跨站分享</a> · <a href="/mcp/_shares/">公开目录</a></p>"#,
        browser_page(&app),
        browser_page(&app)
    );
    let mut count = 0;
    for (id, link) in state
        .store
        .exports()
        .iter()
        .filter(|(_, l)| l.root.owner == actor && l.active())
    {
        count += 1;
        let r = &link.root;
        let detail = if let Some(name) = &link.recipient {
            format!("跨站只读 · {}", escape(name))
        } else {
            let title = if link.visibility == "public" {
                "公开"
            } else {
                "凭链接访问"
            };
            format!(
                "{title} · <a href=\"{0}\"><code>{0}</code></a>",
                escape(&url(&app, id))
            )
        };
        let expiry = if link.expires == 0 {
            "直到撤销".into()
        } else {
            crate::commerce::expiry_label(link.expires, app.settings.commerce.utc_offset_minutes)
                .unwrap_or_else(|_| link.expires.to_string())
        };
        let _ = write!(
            body,
            r#"<section><h2>{device} · {path}</h2><p>{detail}</p><p>{expiry}</p><form class="access-form" method="post" action="{base}/resource"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="device" value="{device}"><input type="hidden" name="path" value="{path}"><input type="hidden" name="share_id" value="{id}"><button name="kind" value="revoke_link">撤销分享</button></form></section>"#,
            device = escape(&r.device),
            path = escape(&r.path),
            csrf = escape(&csrf)
        );
    }
    if count == 0 {
        body.push_str("<p>暂无有效分享。打开挂载资源，选择文件或目录的权限即可创建。</p>");
    }
    document(&app, "我的分享", &body)
}
