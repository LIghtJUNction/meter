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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<snapshot::Object>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    permissions: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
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
fn valid_rights(directory: bool, permissions: &str, sha256: Option<&str>) -> bool {
    match (directory, permissions, sha256) {
        (true, "r-x", None) | (false, "r--" | "rw-", None) => true,
        (false, "--x", Some(hash)) => valid_client(hash),
        _ => false,
    }
}

fn rights_label(rights: &str, l: crate::site::Locale) -> &'static str {
    match rights {
        "rw-" => l.pick("读写单个文件", "Read and write one file"),
        "--x" => l.pick("仅执行指定程序", "Execute the specified program only"),
        "r-x" => l.pick("只读浏览目录", "Read-only directory browsing"),
        _ => l.pick("只读文件", "Read-only file"),
    }
}

impl Export {
    // Older persisted cross-site shares predate explicit write and execution.
    pub(super) fn rights(&self) -> &str {
        self.permissions
            .as_deref()
            .unwrap_or(if self.directory { "r-x" } else { "r--" })
    }

    fn mode(&self) -> &'static str {
        match self.rights() {
            "rw-" => "0600",
            "--x" => "0100",
            "r-x" => "0500",
            _ => "0400",
        }
    }

    fn permits(&self, op: &str, tail: &str) -> bool {
        if !self.valid() || !self.active() || !tail.is_empty() && !self.directory {
            return false;
        }
        match op {
            "stat" => true,
            "ls" => self.directory,
            "read" => self.rights() != "--x" && (!self.directory || !tail.is_empty()),
            "write" => self.rights() == "rw-" && tail.is_empty(),
            "exec" => self.rights() == "--x" && tail.is_empty(),
            _ => false,
        }
    }

    pub(super) fn valid(&self) -> bool {
        safe(&self.root.path)
            && self
                .object
                .as_ref()
                .is_none_or(|o| o.valid() && !self.directory && self.rights() == "r--")
            && valid_rights(self.directory, self.rights(), self.sha256.as_deref())
            && (self.permissions.is_none() || self.visibility == "restricted")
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
    spec.snapshot.is_some()
        || spec.visibility.is_some()
        || spec.sha256.is_some()
        || spec.share_id.is_some()
        || spec.kind == "revoke_link"
        || spec.user.as_deref().is_some_and(|s| s.contains('@'))
}

pub(super) async fn prepare(app: &App, actor: &str, mut spec: ActionSpec) -> Http<ActionSpec> {
    let remote = spec.user.as_deref().filter(|name| name.contains('@'));
    if spec.snapshot == Some(true)
        && (spec.kind != "grant"
            || spec.directory != Some(false)
            || !matches!(spec.permissions.as_deref(), None | Some("r--"))
            || !snapshot::enabled())
    {
        return Err(BAD);
    }
    if spec.group.is_some()
        || spec.mode.is_some()
        || spec.visible.is_some()
        || spec.question.is_some()
        || !spec.choices.is_empty()
        || (spec.sha256.is_some() && (spec.kind != "grant" || remote.is_none()))
    {
        return Err(BAD);
    }
    match spec.kind.as_str() {
        "grant" if spec.share_id.is_none() => {
            if let Some(name) = remote {
                if spec.visibility.is_some()
                    || !valid_rights(
                        spec.directory.ok_or(BAD)?,
                        spec.permissions.as_deref().ok_or(BAD)?,
                        spec.sha256.as_deref(),
                    )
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
pub(super) fn export(spec: &ActionSpec, root: &Resource) -> Export {
    let life = spec.expires_in.unwrap_or(86400);
    Export {
        permissions: spec.permissions.clone(),
        sha256: spec.sha256.clone(),
        root: root.clone(),
        object: spec.object.clone(),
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
        spec.permissions = Some(link.rights().to_owned());
        return Ok(());
    }
    let link = export(spec, root);
    if !link.valid()
        || spec.share_id.is_none()
        || spec.directory.is_none()
        || (link.subject.is_some() && spec.permissions.is_none())
        || !state.store.export_allowed(&link, root, link.directory)
    {
        return Err("invalid share".into());
    }
    Ok(())
}
pub(super) fn apply(state: &mut State, a: &Action) -> Result<()> {
    if a.spec.kind == "publish" && (a.spec.snapshot == Some(true)) != a.spec.object.is_some() {
        return Err("snapshot incomplete".into());
    }
    let link = (a.spec.kind == "publish").then(|| export(&a.spec, &a.resource));
    state.store.change_export(
        &a.requester,
        &a.resource,
        a.revision,
        a.spec.share_id.as_deref().ok_or("missing id")?,
        link,
    )
}

pub(super) fn describe_localized(spec: &ActionSpec, l: crate::site::Locale) -> String {
    match spec.visibility.as_deref() {
        Some("public") => l
            .pick(
                "公开展示，任何人可在本站公开目录发现并下载",
                "Public listing; anyone can discover and download from the public directory",
            )
            .to_owned(),
        Some("unlisted") => l
            .pick(
                "仅凭链接访问，持有链接的任何人均可下载",
                "Unlisted link; anyone with the link can download",
            )
            .to_owned(),
        _ => crate::ui_format!(
            l,
            "跨站授权 · {} · {}",
            "Cross-site grant · {} · {}",
            rights_label(spec.permissions.as_deref().unwrap_or("r--"), l),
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
        if let Some(object) = &a.spec.object {
            reply["snapshot"] = json!(true);
            reply["size"] = json!(object.size);
        }
        if a.spec.remote_id.is_some() {
            reply["permissions"] = json!(a.spec.permissions);
            if let Some(digest) = &a.spec.sha256 {
                reply["sha256"] = json!(digest);
            }
        }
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
    let l = crate::site::Locale::current();
    if a.spec.kind != "publish" {
        return String::new();
    }
    if matches!(a.status, Outcome::Approved(_)) {
        let v = result(app, a, json!({}));
        if let Some(address) = v["url"].as_str() {
            return crate::ui_format!(
                l,
                "<p>下载链接</p><a href=\"{0}\"><code>{0}</code></a>",
                "<p>Download link</p><a href=\"{0}\"><code>{0}</code></a>",
                escape(address)
            );
        }
        return crate::ui_format!(
            l,
            "<p>跨站授权已生效 · {}</p><code>{}</code>",
            "<p>Cross-site grant active · {}</p><code>{}</code>",
            rights_label(a.spec.permissions.as_deref().unwrap_or("r--"), l),
            escape(v["path"].as_str().unwrap_or_default())
        );
    }
    let expiry = match a.spec.expires_in {
        Some(0) => l.pick("直到你撤销", "Until you revoke it").into(),
        n => crate::ui_format!(
            l,
            "批准后 {} 秒",
            "{} seconds after approval",
            n.unwrap_or(86400)
        ),
    };
    let scope = if a.spec.directory == Some(true) {
        l.pick(
            "整个目录，包括今后新增的可读文件。",
            "Entire directory, including readable files added later.",
        )
    } else {
        l.pick(
            "仅此路径的单个文件，替换后会提供新内容。",
            "Only the single file at this path; replacements make new contents available.",
        )
    };
    let identity = a
        .spec
        .remote_id
        .as_deref()
        .map(|v| {
            crate::ui_format!(
                l,
                "<p>接收账号 ID <code>{}</code></p>",
                "<p>Recipient account ID <code>{}</code></p>",
                escape(v)
            )
        })
        .unwrap_or_default();
    if a.spec.snapshot == Some(true) {
        return crate::ui_format!(
            l,
            "{identity}<p><strong>创建离线快照</strong>。批准后将此刻的单个文件复制到中继配置的私有对象存储，最大 32 MiB。设备离线或文件变化后仍可读取此副本。有效期为{expiry}。传到中继的文件流量按段计入账户，即使存储写入失败也可能计费。下载流量同样计入账户。撤销会停止访问并安排删除，已下载的副本无法收回。</p>",
            "{identity}<p><strong>Create an offline snapshot</strong>。Approval copies the current single file to the relay’s configured private object storage, up to 32 MiB. The copy remains readable after the device goes offline or the file changes. Validity: {expiry}. Transfer traffic is charged by segment; failed storage writes may still incur traffic charges. Downloads are charged too. Revoking stops access and schedules deletion; copies already downloaded cannot be recovered.</p>"
        );
    }
    if a.spec.permissions.as_deref() == Some("--x") {
        return crate::ui_format!(
            l,
            "{identity}<p><strong>仅执行此程序</strong>。请核对 SHA-256 指纹。</p><code>{}</code><p>对方可重复运行该程序并查看输出。程序以发布端用户的身份运行，不接收对方提供的参数或输入。程序内容变化后需要重新授权。</p><p>有效期为{expiry}。撤销后无法再发起执行，已经发生的更改会保留。</p>",
            "{identity}<p><strong>Execute this program only</strong>。Review the SHA-256 fingerprint.</p><code>{}</code><p>The recipient may run the program repeatedly and see output. It runs as the publisher user and accepts no recipient-supplied arguments or input. Changes to program contents require a new grant.</p><p>Validity: {expiry}. Revocation prevents future execution; prior changes remain.</p>",
            escape(a.spec.sha256.as_deref().unwrap_or_default())
        );
    }
    if a.spec.permissions.as_deref() == Some("rw-") {
        return crate::ui_format!(
            l,
            "{identity}<p><strong>允许读取并覆盖这个文件</strong>。对方可在授权期间反复替换文件内容。授权仅适用于这个路径，不包含其他文件或执行权限。</p><p>有效期为{expiry}。撤销无法恢复已覆盖的内容。</p>",
            "{identity}<p><strong>Allow reading and overwriting this file</strong>。The recipient may repeatedly replace file contents during the grant. Authorization applies only to this path, not other files or execution.</p><p>Validity: {expiry}. Revoking cannot restore overwritten content.</p>"
        );
    }
    crate::ui_format!(
        l,
        "{identity}<p>{scope}有效期为{expiry}。设备需在线，下载流量计入你的账户。撤销不能收回已下载的副本。</p>",
        "{identity}<p>{scope}Validity: {expiry}. The device must remain online and downloads count against your account. Revocation cannot retrieve downloaded copies.</p>"
    )
}

pub(super) fn controls(app: &App, root: &Resource, start: &str, body: &mut String) {
    let l = crate::site::Locale::current();
    if !safe(&root.path) {
        return;
    }
    let storage = if snapshot::enabled() {
        l.pick(r#"<label>文件来源<select name="snapshot"><option value="false">实时读取，设备须在线</option><option value="true">离线快照，单文件最多 32 MiB</option></select></label>"#, r#"<label>File source<select name="snapshot"><option value="false">Read live; device must be online</option><option value="true">Offline snapshot; one file up to 32 MiB</option></select></label>"#)
    } else {
        l.pick(
            "<p>实时读取，设备须在线。</p>",
            "<p>Read live; device must be online.</p>",
        )
    };
    let _ = crate::ui_write!(
        l,
        body,
        r#"<section class="panel-card"><h2>创建分享链接</h2>{start}<input type="hidden" name="kind" value="grant"><label>访问范围<select name="visibility"><option value="unlisted">获得链接的人</option><option value="public">所有人，在公开目录展示</option></select></label><label>内容<select name="directory"><option value="false">单个文件</option><option value="true">整个目录及今后新增的文件</option></select></label>{storage}<label>有效期<select name="expires_in"><option value="86400">1 天</option><option value="604800">7 天</option><option value="2592000">30 天</option><option value="0">直到撤销</option></select></label><p>仅供下载。隐藏文件、程序、工具和上锁的内容不可访问。</p><button>检查分享范围</button></form>"#,
        r#"<section class="panel-card"><h2>Share link</h2>{start}<input type="hidden" name="kind" value="grant"><label>Access scope<select name="visibility"><option value="unlisted">Anyone with the link</option><option value="public">Everyone, listed publicly</option></select></label><label>Content<select name="directory"><option value="false">Single file</option><option value="true">Entire directory and files added later</option></select></label>{storage}<label>Validity<select name="expires_in"><option value="86400">1 day</option><option value="604800">7 days</option><option value="2592000">30 days</option><option value="0">Until revoked</option></select></label><p>Download only. Hidden files, programs, tools and locked content are inaccessible.</p><button>Review share scope</button></form>"#
    );
    let _ = crate::ui_write!(
        l,
        body,
        r#"<details><summary>跨站写入或执行</summary>{start}<input type="hidden" name="kind" value="remote_active"><label>接收账号<input name="user" placeholder="alice@relay.example" required maxlength="320" pattern="[^@]+@[^@]+"></label><label>授权范围<select name="permissions"><option value="rw-">6 (rw-) — 读取并覆盖此文件</option><option value="--x">1 (--x) — 仅执行此程序（不接受参数）</option></select></label><label>程序的 SHA-256（执行时必填，写入时留空）<input name="sha256" autocomplete="off" maxlength="64" pattern="[0-9a-f]{{64}}"></label><label>有效期<select name="expires_in"><option value="3600">1 小时</option><option value="86400">1 天</option><option value="604800">7 天</option></select></label><p>仅适用于指定账号和单个文件。程序须由发布端单独挂载。</p><button>核对授权</button></form></details>"#,
        r#"<details><summary>Cross-site write or execute</summary>{start}<input type="hidden" name="kind" value="remote_active"><label>Recipient account<input name="user" placeholder="alice@relay.example" required maxlength="320" pattern="[^@]+@[^@]+"></label><label>Grant scope<select name="permissions"><option value="rw-">6 (rw-) — Read and overwrite this file</option><option value="--x">1 (--x) — Execute this program only (no arguments)</option></select></label><label>Program SHA-256 (required for execution; leave empty for write)<input name="sha256" autocomplete="off" maxlength="64" pattern="[0-9a-f]{{64}}"></label><label>Validity<select name="expires_in"><option value="3600">1 hour</option><option value="86400">1 day</option><option value="604800">7 days</option></select></label><p>Applies only to the named account and one file. The program must be mounted separately by the publisher.</p><button>Review grant</button></form></details>"#
    );
    if snapshot::enabled() {
        let _ = crate::ui_write!(
            l,
            body,
            r#"<details><summary>向跨站账号发送离线快照</summary>{start}<input type="hidden" name="kind" value="grant"><input type="hidden" name="snapshot" value="true"><input type="hidden" name="permissions" value="r--"><label>接收账号<input name="user" required maxlength="320" placeholder="alice@relay.example" pattern="[^@]+@[^@]+"></label><label>有效期<select name="expires_in"><option value="86400">1 天</option><option value="604800">7 天</option><option value="2592000">30 天</option></select></label><p>仅供指定账号读取，单文件最多 32 MiB。</p><button>检查分享范围</button></form></details>"#,
            r#"<details><summary>Send offline snapshot to cross-site account</summary>{start}<input type="hidden" name="kind" value="grant"><input type="hidden" name="snapshot" value="true"><input type="hidden" name="permissions" value="r--"><label>Recipient account<input name="user" required maxlength="320" placeholder="alice@relay.example" pattern="[^@]+@[^@]+"></label><label>Validity<select name="expires_in"><option value="86400">1 day</option><option value="604800">7 days</option><option value="2592000">30 days</option></select></label><p>Read by named account only; one file up to 32 MiB.</p><button>Review share scope</button></form></details>"#
        );
    }
    if let Ok(state) = app.access.lock() {
        for (id, link) in state
            .store
            .exports()
            .iter()
            .filter(|(_, l)| l.root == *root && l.active())
        {
            let desc = if let Some(name) = &link.recipient {
                crate::ui_format!(
                    l,
                    "跨站{} · {}",
                    "Cross-site {} · {}",
                    rights_label(link.rights(), l),
                    escape(name)
                )
            } else {
                let title = if link.visibility == "public" {
                    l.pick("公开", "Public")
                } else {
                    l.pick("凭链接访问", "Unlisted link")
                };
                format!(
                    "{title} · <a href=\"{0}\"><code>{0}</code></a>",
                    escape(&url(app, id))
                )
            };
            let storage_kind = if link.object.is_some() {
                l.pick(" · 离线快照", " · Offline snapshot")
            } else {
                ""
            };
            let _ = crate::ui_write!(
                l,
                body,
                r#"<p>{desc}{storage_kind}</p>{start}<input type="hidden" name="share_id" value="{id}"><button name="kind" value="revoke_link">撤销分享</button></form>"#,
                r#"<p>{desc}{storage_kind}</p>{start}<input type="hidden" name="share_id" value="{id}"><button name="kind" value="revoke_link">Revoke share</button></form>"#
            );
        }
    }
    body.push_str(l.pick(
        r#"<p><a href="/mcp/_shares/">查看公开目录</a></p></section>"#,
        r#"<p><a href="/mcp/_shares/">View public directory</a></p></section>"#,
    ));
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
    let operation = request["op"].as_str().ok_or(BAD)?;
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
                    entries.push(json!({"path":format!("{path}/{alias}"),"name":alias,"source":format!("/_users/{owner}@{}/~{}{}",authority(app),l.root.device,l.root.path),"kind":if l.directory{"directory"}else{"file"},"mode":l.mode(),"permissions":l.rights()}));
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
            .filter(|l| visible(l) && l.name() == name && l.permits(operation, tail))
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
    if !l.permits(operation, tail) {
        return Err(MISSING);
    }
    Ok(json!({"id":key,"tail":tail,"request":request,"subject":id}))
}

pub(super) fn authorize(app: &App, q: &Value) -> Http<(String, Value)> {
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
    match q.get("operation").and_then(Value::as_str) {
        Some("download") if link.subject.is_none() => (),
        Some(op) if link.permits(op, tail) => (),
        // Earlier receivers only support read-only checks.
        None if matches!(link.rights(), "r--" | "r-x") => (),
        _ => return Err(MISSING),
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
    if let Some(object) = &link.object {
        // Omit publisher identity entirely. An older receiver must never
        // substitute the live file for an immutable share.
        return Ok((
            target.owner.clone(),
            json!({"path":target.path,"snapshot_size":object.size,"permissions":"r--"}),
        ));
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
        json!({"owner_key":receiver_key(&target.owner),"device":target.device,"path":target.path,"names":names,"root":link.root.path,"permissions":link.rights(),"sha256":link.sha256}),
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
        Some("capture") => snapshot::capture(&app, &q),
        Some("snapshot") => snapshot::read(&app, &q).await,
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
    let l = crate::site::Locale::current();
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
    let mut body = crate::ui_format!(
        l,
        r#"<div class="toolbar"><h2 class="panel-title">我的分享</h2><div class="actions"><a href="{}">收到的跨站分享</a><a href="/mcp/_shares/">公开目录</a></div></div><div class="panel-stack">"#,
        r#"<div class="toolbar"><h2 class="panel-title">My shares</h2><div class="actions"><a href="{}">Incoming cross-site shares</a><a href="/mcp/_shares/">Public directory</a></div></div><div class="panel-stack">"#,
        crate::mounts::system_directory_link(browser_page(&app), "/_shared")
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
            crate::ui_format!(
                l,
                "跨站{} · {}",
                "Cross-site {} · {}",
                rights_label(link.rights(), l),
                escape(name)
            )
        } else {
            let title = if link.visibility == "public" {
                l.pick("公开", "Public")
            } else {
                l.pick("凭链接访问", "Unlisted link")
            };
            format!(
                "{title} · <a href=\"{0}\"><code>{0}</code></a>",
                escape(&url(&app, id))
            )
        };
        let storage_kind = if link.object.is_some() {
            l.pick(" · 离线快照", " · Offline snapshot")
        } else {
            ""
        };
        let expiry = if link.expires == 0 {
            l.pick("直到撤销", "Until revoked").into()
        } else {
            crate::commerce::expiry_label(link.expires, app.settings.commerce.utc_offset_minutes)
                .unwrap_or_else(|_| link.expires.to_string())
        };
        let _ = crate::ui_write!(
            l,
            body,
            r#"<section class="panel-card"><h2>/{device}{path}</h2><p>{detail}{storage_kind}</p><p>{expiry}</p><form class="access-form" method="post" action="{base}/resource"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="device" value="{device}"><input type="hidden" name="path" value="{path}"><input type="hidden" name="share_id" value="{id}"><button name="kind" value="revoke_link">撤销分享</button></form></section>"#,
            r#"<section class="panel-card"><h2>/{device}{path}</h2><p>{detail}{storage_kind}</p><p>{expiry}</p><form class="access-form" method="post" action="{base}/resource"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="device" value="{device}"><input type="hidden" name="path" value="{path}"><input type="hidden" name="share_id" value="{id}"><button name="kind" value="revoke_link">Revoke share</button></form></section>"#,
            device = escape(&r.device),
            path = escape(&r.path),
            csrf = escape(&csrf)
        );
    }
    if count == 0 {
        body.push_str(l.pick(
            r#"<section class="panel-card"><p class="status">暂无有效分享。打开我的资源，选择文件或目录的权限即可创建。</p></section>"#,
            r#"<section class="panel-card"><p class="status">No active shares. Open My Resources and choose a file or directory’s permissions to create one.</p></section>"#,
        ));
    }
    body.push_str("</div>");
    let wrapped = crate::mounts::shell(browser_page(&app), crate::mounts::Tab::Shares, &body);
    document(&app, l.pick("我的分享", "My shares"), &wrapped)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(directory: bool, permissions: Option<&str>) -> Export {
        serde_json::from_value(json!({
            "root":{"owner":"12","device":"light","path":"/docs/test"},
            "directory":directory, "permissions":permissions,
            "recipient":"alice@peer.example", "subject":"45@peer.example",
            "visibility":"restricted","expires":0,
            "sha256":(permissions==Some("--x")).then(||"a".repeat(64))
        }))
        .unwrap()
    }

    #[test]
    fn active_permissions_require_a_named_recipient_and_one_exact_file() {
        for rights in ["rw-", "--x"] {
            let op = if rights == "rw-" { "write" } else { "exec" };
            let mut link = grant(false, Some(rights));
            assert!(link.valid());
            assert!(link.permits(op, ""));
            assert!(link.permits("stat", ""));
            assert_eq!(link.permits("read", ""), rights == "rw-");
            for bad in ["ls", "create", "append", "edit", "share", "unknown"] {
                assert!(!link.permits(bad, ""));
            }
            for other in ["write", "exec"] {
                assert!(!link.permits(other, "/sibling"));
                assert_eq!(link.permits(other, ""), other == op);
            }
            assert!(!grant(true, Some(rights)).valid());
            link.expires = 1;
            assert!(!link.permits(op, ""));
            link.expires = 0;
            link.subject = None;
            link.recipient = None;
            for visibility in ["public", "unlisted"] {
                link.visibility = visibility.into();
                assert!(!link.valid());
                assert!(!link.permits(op, ""));
            }
        }
    }

    #[test]
    fn only_executable_grants_accept_a_required_sha256() {
        for hash in [
            None,
            Some("bad".into()),
            Some("F".repeat(64)),
            Some("0".repeat(65)),
        ] {
            let mut link = grant(false, Some("--x"));
            link.sha256 = hash;
            assert!(!link.valid());
        }
        for rights in ["r--", "r-x", "rw-"] {
            let mut link = grant(rights == "r-x", Some(rights));
            link.sha256 = Some("b".repeat(64));
            assert!(!link.valid());
        }
        assert!(!grant(false, Some("rwx")).valid());
    }

    #[test]
    fn legacy_shares_and_directory_traversal_never_give_active_rights() {
        for link in [
            grant(false, None),
            grant(true, None),
            grant(true, Some("r-x")),
        ] {
            assert!(link.valid());
            assert!(link.permits("read", if link.directory { "/file" } else { "" }));
            for op in ["write", "exec"] {
                assert!(!link.permits(op, ""));
                assert!(!link.permits(op, "/file"));
            }
        }
    }
}
