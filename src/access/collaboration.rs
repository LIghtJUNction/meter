//! Bind each approval to a specific identity, direction, scope and lifetime.
use super::*;

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    kind: String,
    #[serde(default)]
    read_sample: bool,
    user: Option<String>,
    permissions: Option<String>,
    expires_in: Option<u64>,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    pub(super) select: bool,
    team: Option<String>,
    role: Option<String>,
}

impl Plan {
    pub(super) fn is_team(&self) -> bool {
        self.kind.starts_with("team_")
    }
}

fn fixture(name: &str) -> bool {
    demo::NAMES.contains(&name)
}

fn checked(owner: &str, device: &str, path: &str) -> Result<Resource> {
    let r = Resource {
        owner: owner.into(),
        device: device.into(),
        path: path.into(),
    };
    if !store::valid_resource(&r)
        || !device
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err("invalid device or resource".into());
    }
    Ok(r)
}

fn own_path(actor: &str, path: &str) -> Result<Resource> {
    let rest = if let Some(rest) = path.strip_prefix("/_hosts/") {
        rest
    } else if let Some(rest) = path.strip_prefix('/')
        && !rest.is_empty()
        && !rest.starts_with('_')
    {
        rest
    } else {
        return Err("explicit device required".into());
    };
    let (device, tail) = rest.split_once('/').unwrap_or((rest, ""));
    if device.starts_with('_') {
        return Err("invalid device or resource".into());
    }
    checked(actor, device, &format!("/{tail}"))
}

fn projection(app: &App, actor: &str, path: &str, select: bool) -> Result<(Resource, String)> {
    let rest = path.strip_prefix("/_users/").ok_or("user required")?;
    let (user, tail) = rest.split_once('/').unwrap_or((rest, ""));
    if fixture(user) {
        return Ok((demo::resource(path, actor)?, user.into()));
    }
    let (subject, name) = owner(app, actor, Some(user)).map_err(|_| "user unavailable")?;
    if subject == actor || user.is_empty() {
        return Err("another user is required".into());
    }
    if select && tail.is_empty() {
        return Ok((checked(&subject, "default", "/")?, name));
    }
    let named = tail.strip_prefix('~').ok_or("explicit device required")?;
    let (device, relative) = named.split_once('/').unwrap_or((named, ""));
    Ok((checked(&subject, device, &format!("/{relative}"))?, name))
}

pub(super) fn revision(state: &State, action: &Action) -> u64 {
    if action.spec.kind.starts_with("team_") {
        state.teams.revision()
    } else if action.spec.kind.starts_with("test_") {
        0
    } else {
        state.store.revision()
    }
}

fn begin(
    app: &App,
    state: &mut State,
    actor: &str,
    client: &str,
    path: &str,
    plan: Plan,
) -> Result<Value> {
    let (_, actor_name) = owner(app, actor, None).map_err(|_| "account unavailable")?;
    let mut name = actor_name.clone();
    let mut approver = actor.to_owned();
    let mut kind = plan.kind.clone();
    let mut user = plan.user.clone();
    let mut recipient = None;
    let mut lifetime = None;
    let resource;
    let peer = plan.user.as_deref().unwrap_or_default();
    if plan.read_sample && (kind != "invite" || !fixture(peer)) {
        return Err("sample checks require a test invitation".into());
    }
    let is_team = kind.starts_with("team_");
    if !is_team && (plan.team.is_some() || plan.role.is_some()) {
        return Err("unexpected team fields".into());
    }
    if kind != "request" && (plan.select || !plan.paths.is_empty()) {
        return Err("unexpected selections".into());
    }
    let bits = if matches!(kind.as_str(), "invite" | "request") {
        let seconds = plan.expires_in.unwrap_or(600);
        if !(1..=604800).contains(&seconds) {
            return Err("invalid lifetime".into());
        }
        lifetime = Some(seconds);
        permissions(plan.permissions.as_deref().unwrap_or("r--"))?
    } else {
        if plan.permissions.is_some() || plan.expires_in.is_some() {
            return Err("unexpected permissions".into());
        }
        0
    };
    match kind.as_str() {
        "team_create" | "team_add" | "team_remove" => {
            let team = plan
                .team
                .as_deref()
                .filter(|s| teams::valid_name(s))
                .ok_or("team required")?;
            if !path.is_empty()
                || (kind == "team_create") != plan.user.is_none()
                || (kind == "team_add"
                    && !matches!(plan.role.as_deref(), Some("reader" | "writer")))
                || (kind != "team_add" && plan.role.is_some())
            {
                return Err("invalid team change".into());
            }
            if kind != "team_create" {
                let directory = app.directory.lock().map_err(|_| "directory unavailable")?;
                let id = if kind == "team_remove" {
                    state.teams.member(actor, team, |id| {
                        id == peer
                            || directory.account(id).name().eq_ignore_ascii_case(peer)
                            || directory.matches_name(id, peer)
                    })
                } else {
                    directory.resolve_name(peer)
                }
                .filter(|id| id != actor)
                .ok_or("member unavailable")?;
                recipient = Some(id);
            }
            resource = checked(actor, "team", &format!("/{team}"))?;
        }
        "request" | "release" => {
            if plan.user.is_some() {
                return Err("recipient is the authenticated requester".into());
            }
            (resource, name) = projection(app, actor, path, plan.select)?;
            recipient = Some(actor.to_owned());
            user = Some(actor_name);
            if fixture(&name) {
                if lifetime.is_some_and(|v| v > 1800) {
                    return Err("test lifetime exceeds 1800s".into());
                }
                kind = format!("test_{kind}");
            } else if kind == "request" {
                if !state.store.visible(&resource.owner) {
                    return Err("user unavailable".into());
                }
                approver = resource.owner.clone();
            }
            if plan.select
                && (!plan.paths.is_empty()
                    || resource.path != "/"
                    || path != format!("/_users/{name}"))
            {
                return Err("owner selection requires a user root".into());
            }
            if !plan.paths.is_empty()
                && (resource.path != "/"
                    || plan.paths.len() > 12
                    || plan
                        .paths
                        .iter()
                        .enumerate()
                        .any(|(i, p)| p == "/" || plan.paths[..i].contains(p)))
            {
                return Err("invalid resource choices".into());
            }
            for p in &plan.paths {
                let r = checked(&resource.owner, &resource.device, p)?;
                if fixture(&name) {
                    demo::validate(&r, bits)?;
                }
            }
            if kind == "test_request" && plan.paths.is_empty() && !plan.select {
                demo::validate(&resource, bits)?;
            }
            if kind == "release"
                && !state
                    .store
                    .view(&resource)
                    .grants
                    .iter()
                    .any(|g| g.subject == actor)
            {
                return Err("no active share".into());
            }
        }
        "invite" | "revoke" | "probe" => {
            resource = own_path(actor, path)?;
            if fixture(peer) {
                let id = demo::subject(peer, actor);
                if kind == "probe" {
                    let read_sample = state
                        .demo
                        .probe(&id, &resource)
                        .ok_or("test invitation unavailable")?;
                    if !state
                        .store
                        .check(actor, client, &resource, Operation::Read)
                        .allowed
                    {
                        return Err("test invitation unavailable".into());
                    }
                    return Ok(
                        json!({"allowed":true,"read_sample":read_sample,"owner_key":receiver_key(actor),"device":resource.device,"path":resource.path}),
                    );
                }
                if kind == "invite" && (bits != store::READ || lifetime.is_some_and(|v| v > 1800)) {
                    return Err("test invitation only permits a read check".into());
                }
                kind = format!("test_{kind}");
                recipient = Some(id);
            } else {
                if kind != "invite" || peer.is_empty() {
                    return Err("unknown test user".into());
                }
                let (id, canonical) =
                    owner(app, actor, Some(peer)).map_err(|_| "recipient unavailable")?;
                if id == actor {
                    return Err("self invitation".into());
                }
                recipient = Some(id);
                user = Some(canonical);
            }
        }
        _ => return Err("unknown collaboration action".into()),
    }
    let spec = ActionSpec {
        kind,
        user,
        permissions: (bits != 0).then(|| plan.permissions.clone().unwrap_or_else(|| "r--".into())),
        expires_in: lifetime,
        plan: Some(plan),
        ..Default::default()
    };
    let mut action = Action {
        requester: actor.to_owned(),
        approver,
        client: client.into(),
        resource,
        owner_name: name,
        spec,
        resolved_group: vec![],
        recipient,
        revision: 0,
        expires: now() + ACTION_SECONDS,
        csrf: crate::random()?,
        status: Outcome::Pending,
    };
    action.revision = revision(state, &action);
    let id = state.insert(action.clone())?;
    Ok(action_reply(app, &id, &action))
}

pub(super) fn process(
    app: &App,
    actor: &str,
    query: &AccessRequest,
) -> std::result::Result<Value, StatusCode> {
    let client = query
        .client
        .as_deref()
        .filter(|s| valid_client(s))
        .ok_or(StatusCode::BAD_REQUEST)?;
    let path = query.path.as_deref().unwrap_or_default();
    if query.owner.is_some() || query.device.is_some() {
        return Err(StatusCode::FORBIDDEN);
    }
    let mut state = app
        .access
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    state.reap();
    match query.op.as_str() {
        "workspace" => {
            let verb = query.permission.as_deref().ok_or(StatusCode::BAD_REQUEST)?;
            let args = query.action.as_ref().unwrap_or(&Value::Null);
            if demo::matches(path) {
                demo::fs(&state.demo, actor, verb, path, args)
            } else {
                let (_, name) = owner(app, actor, None)?;
                state.teams.fs(actor, &name, verb, path, args)
            }
            .map_err(|_| StatusCode::FORBIDDEN)
        }
        "inbox" => Ok(inbox(app, &state, actor)),
        "cancel" => {
            let id = query.action_id.as_ref().ok_or(StatusCode::BAD_REQUEST)?;
            let a = state
                .actions
                .get_mut(id)
                .filter(|a| {
                    a.spec.plan.is_some()
                        && a.requester == actor
                        && a.status == Outcome::Pending
                        && a.expires > now()
                })
                .ok_or(StatusCode::NOT_FOUND)?;
            a.status = Outcome::Cancelled;
            Ok(json!({"status":"cancelled"}))
        }
        "collaboration" => {
            let plan: Plan =
                serde_json::from_value(query.action.clone().ok_or(StatusCode::BAD_REQUEST)?)
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
            begin(app, &mut state, actor, client, path, plan).map_err(|_| StatusCode::BAD_REQUEST)
        }
        _ => Err(StatusCode::BAD_REQUEST),
    }
}

fn inbox(app: &App, state: &State, actor: &str) -> Value {
    let mut entries = Vec::new();
    for (id, a) in &state.actions {
        if a.spec.plan.is_some()
            && (a.approver == actor || a.requester == actor)
            && a.expires > now()
            && a.status == Outcome::Pending
            && a.revision == revision(state, a)
        {
            let mut item = action_reply(app, id, a);
            item["can_approve"] = json!(a.approver == actor);
            item["can_cancel"] = json!(a.requester == actor);
            entries.push(item);
        }
    }
    entries.sort_by_key(|item| item["expires_at"].as_u64());
    json!({"entries":entries})
}

pub(super) fn snapshot(dir: &crate::accounts::Directory, a: &Action) -> bool {
    if !dir.allowed(&a.requester) {
        return false;
    }
    let user = a.spec.user.as_deref().unwrap_or("");
    match a.spec.kind.as_str() {
        "team_create" | "team_remove" | "test_request" | "test_release" | "test_invite"
        | "test_revoke" | "release" => true,
        "request" => {
            dir.matches_name(&a.resource.owner, &a.owner_name)
                && dir.matches_name(&a.requester, user)
        }
        "invite" | "team_add" => {
            a.recipient
                .as_deref()
                .is_some_and(|id| dir.matches_name(id, user))
                && (a.spec.kind != "invite" || dir.matches_name(&a.requester, &a.owner_name))
        }
        _ => false,
    }
}

pub(super) fn accept(state: &mut State, a: &Action, form: &Submission) -> Result<Option<String>> {
    let spec = &a.spec;
    let plan = spec.plan.as_ref().ok_or("plan required")?;
    let dest = a.recipient.as_deref();
    let r = &a.resource;
    if spec.kind.starts_with("team_") {
        state.teams.change(
            &a.requester,
            plan.team.as_deref().ok_or("team required")?,
            &spec.kind,
            dest,
            plan.role.as_deref(),
            a.revision,
        )?;
        return Ok(None);
    }
    let who = dest.ok_or("recipient required")?;
    if spec.kind == "release" {
        if who != a.requester {
            return Err("recipient mismatch".into());
        }
        state.store.revoke(&r.owner, r, who, a.revision)?;
        return Ok(None);
    }
    if matches!(spec.kind.as_str(), "test_revoke" | "test_release") {
        state.demo.update(who, r, 0, 0, false)?;
        return Ok(None);
    }
    let bits = permissions(spec.permissions.as_deref().ok_or("permissions required")?)?;
    let until = now() + spec.expires_in.ok_or("expiry required")?;
    let test = spec.kind == "test_request";
    let mut selected = Vec::new();
    if plan.select {
        if test {
            let chosen = form.selected.as_deref().ok_or("select a file")?;
            selected.push(demo::resource(
                &format!("/_users/{}{chosen}", a.owner_name),
                &a.requester,
            )?);
        } else {
            for chosen in form.scopes.iter().chain(form.selected.iter()) {
                let item = own_path(&r.owner, chosen)?;
                if selected.contains(&item) {
                    return Err("duplicate selection".into());
                }
                selected.push(item);
            }
        }
        if selected.is_empty()
            || selected.len() > 12
            || selected.iter().any(|item| item.path == "/")
        {
            return Err("select a named resource".into());
        }
    } else if !plan.paths.is_empty() {
        for &index in &form.picks {
            let p = plan.paths.get(index).ok_or("bad choice")?;
            let resource = checked(&r.owner, &r.device, p)?;
            if selected.contains(&resource) {
                return Err("repeated choice".into());
            }
            selected.push(resource);
        }
        if selected.is_empty() {
            return Err("choose at least one resource".into());
        }
    } else {
        selected.push(r.clone());
    }
    if test {
        for r in &selected {
            demo::validate(r, bits)?;
        }
        state.demo.batch(who, &selected, bits, until)?;
    } else if spec.kind == "test_invite" {
        state.demo.update(who, r, bits, until, plan.read_sample)?;
    } else {
        if (spec.kind == "request" && a.approver != r.owner)
            || (spec.kind == "invite" && (a.approver != who || a.requester != r.owner))
        {
            return Err("wrong approver".into());
        }
        state.store.grant_many(
            &r.owner,
            &selected,
            Grant {
                subject: who.to_owned(),
                permissions: bits,
                expires_at: until,
                permission_version: store::PERMISSION_VERSION,
            },
            a.revision,
        )?;
    }
    if spec.kind == "test_invite" {
        return Ok(Some(serde_json::to_string(&[format!(
            "/_hosts/{}{}",
            r.device, r.path
        )])?));
    }
    Ok(Some(serde_json::to_string(
        &selected
            .iter()
            .map(|r| format!("/_users/{}/~{}{}", a.owner_name, r.device, r.path))
            .collect::<Vec<_>>(),
    )?))
}
pub(super) fn description_localized(a: &Action, l: crate::site::Locale) -> String {
    let spec = &a.spec;
    let user = spec.user.as_deref().unwrap_or_default();
    let perm = spec.permissions.as_deref().unwrap_or("");
    let r = &a.resource;
    let name = &a.owner_name;
    let target = format!("/_users/{name}/~{}{}", r.device, r.path);
    let team = spec
        .plan
        .as_ref()
        .and_then(|p| p.team.as_deref())
        .unwrap_or("");
    match spec.kind.as_str() {
        "test_request" => {
            crate::ui_format!(
                l,
                "以测试用户 {name} 的身份批准本次练习，申请人 {user}，权限 {perm}",
                "Approve practice as test user {name}, requester {user}, permissions {perm}"
            )
        }
        "test_release" | "release" => {
            crate::ui_format!(l, "放弃对 {target} 的授权", "Release access to {target}")
        }
        "test_invite" if spec.plan.as_ref().is_some_and(|p| p.read_sample) => crate::ui_format!(
            l,
            "允许 {user} 测试读取 /{}{} 的首个字节。只返回是否成功，内容不回传。请使用专门的测试文件。",
            "Allow {user} to test reading the first byte of /{}{}. Only success status is returned, not content. Use a dedicated test file.",
            r.device,
            r.path
        ),
        "test_invite" => crate::ui_format!(
            l,
            "邀请 {user} 测试 /{}{} 的访问权限。仅核对这一路径的元数据，不读取正文或执行命令。",
            "Invite {user} to test access to /{}{}. Only its metadata is checked; no file content or commands.",
            r.device,
            r.path
        ),
        "test_revoke" => crate::ui_format!(
            l,
            "撤销 {user} 对 {target} 的测试权限",
            "Revoke test access for {user} to {target}"
        ),
        "request" => crate::ui_format!(
            l,
            "{user} 申请访问 {name} 的资源，权限 {perm}",
            "{user} requests access to resources of {name}, permissions {perm}"
        ),
        "invite" if a.requester == a.approver => {
            crate::ui_format!(
                l,
                "邀请 {user} 访问 {target}，权限 {perm}。对方接受后才能使用。",
                "Invite {user} to access {target}, permissions {perm}. They must accept before access."
            )
        }
        "invite" => crate::ui_format!(
            l,
            "{name} 邀请你访问 {target}，权限 {perm}",
            "{name} invites you to access {target}, permissions {perm}"
        ),
        "team_create" => crate::ui_format!(
            l,
            "创建团队目录 /_teams/{team}",
            "Create team directory /_teams/{team}"
        ),
        "team_add" => crate::ui_format!(
            l,
            "将 {user} 设为 /_teams/{team} 的{}",
            "Set {user} as {} for /_teams/{team}",
            if spec.plan.as_ref().and_then(|p| p.role.as_deref()) == Some("writer") {
                l.pick("写入者", "writer")
            } else {
                l.pick("读者", "reader")
            }
        ),
        "team_remove" => crate::ui_format!(
            l,
            "移除 {user} 对 /_teams/{team} 的所有访问权限",
            "Remove all access for {user} to /_teams/{team}"
        ),
        _ => l.pick("操作无效", "Invalid operation").into(),
    }
}

pub(super) fn fields(body: &mut String, a: &Action, picker: Option<&str>) {
    let l = crate::site::Locale::current();
    let Some(p) = a.spec.plan.as_ref() else {
        return;
    };
    if let Some(seconds) = a.spec.expires_in {
        let _ = crate::ui_write!(
            l,
            body,
            "<p>授权自生效起持续 {seconds} 秒。可在协作页提前撤销。</p>",
            "<p>Authorization lasts {seconds} seconds after activation. Revoke it early on the collaboration page.</p>"
        );
        if matches!(a.spec.kind.as_str(), "request" | "invite") {
            body.push_str(l.pick("<p>目录授权会覆盖子项。授予执行权限时，对方可使用发布进程的身份运行程序。请核对设备、路径与权限。</p>", "<p>Directory authorization includes child items. Execution permission lets the recipient run programs as the publisher process. Review the device, path and permissions.</p>"));
            if a.resource.path == "/" && p.paths.is_empty() && !p.select {
                body.push_str(
                    l.pick("<p role=\"alert\"><strong>这将授权整台设备上的所有普通挂载资源。</strong></p>", "<p role=\"alert\"><strong>This authorizes all regular mounted resources on the entire device.</strong></p>"),
                );
            }
        }
    }
    if p.select {
        if fixture(&a.owner_name) {
            body.push_str(l.pick(r#"<label>选择一项测试资源<select name="selected" required><option value="">请选择</option><option>/hello.txt</option><option>/docs/example.txt</option><option>/bin/echo</option></select></label>"#, r#"<label>Choose a test resource<select name="selected" required><option value="">Choose an option</option><option>/hello.txt</option><option>/docs/example.txt</option><option>/bin/echo</option></select></label>"#));
        } else {
            if let Some(html) = picker {
                body.push_str(html);
            } else {
                body.push_str(l.pick(r#"<p><a href="?path=%2F_hosts">浏览设备并勾选资源</a></p><label>或输入资源路径<input name="selected" placeholder="/light/docs/readme.txt" required maxlength="4096"></label>"#, r#"<p><a href="?path=%2F_hosts">Browse devices and select resources</a></p><label>Or enter a resource path<input name="selected" placeholder="/light/docs/readme.txt" required maxlength="4096"></label>"#));
            }
        }
    }
    if !p.paths.is_empty() {
        body.push_str(l.pick(
            "<fieldset><legend>只授权勾选的资源</legend>",
            "<fieldset><legend>Authorize selected resources only</legend>",
        ));
        for (i, path) in p.paths.iter().enumerate() {
            let _ = write!(
                body,
                r#"<label><input type="checkbox" name="pick" value="{i}"><code>{}</code></label>"#,
                escape(path)
            );
        }
        body.push_str("</fieldset>");
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PageQuery {
    pub(super) path: Option<String>,
}

pub(super) async fn page(
    ExtractState(app): ExtractState<Arc<App>>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Response {
    let l = crate::site::Locale::current();
    let base = prefix(&app);
    let navigation = account_browser_prefix(&app);
    let endpoint = format!("{base}/collaboration");
    let Some(actor) = app.subject(&headers) else {
        return login(&app, &endpoint);
    };
    let Ok(csrf) = form_csrf(&app, &headers) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let start = format!(
        r#"<form method="post" action="{endpoint}" class="access-form"><input type="hidden" name="csrf" value="{}">"#,
        escape(&csrf)
    );
    let mut html = crate::ui_format!(
        l,
        r#"<div class="toolbar"><h2 class="panel-title">协作审批</h2><div class="actions"><a href="{navigation}/profile">可见性设置</a><a href="{endpoint}">刷新</a></div></div><div class="panel-stack"><div class="panel-grid"><section class="panel-card"><h2>待处理</h2>"#,
        r#"<div class="toolbar"><h2 class="panel-title">Collaboration</h2><div class="actions"><a href="{navigation}/profile">Profile visibility</a><a href="{endpoint}">Refresh</a></div></div><div class="panel-stack"><div class="panel-grid"><section class="panel-card"><h2>Pending</h2>"#
    );
    {
        let Ok(state) = app.access.lock() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let pending = inbox(&app, &state, actor);
        if let Some(items) = pending["entries"].as_array() {
            if items.is_empty() {
                html.push_str(l.pick(
                    "<p>暂无请求或邀请。</p>",
                    "<p>No requests or invitations.</p>",
                ));
            }
            for item in items {
                let id = item["action_id"].as_str().unwrap_or("");
                let _ = write!(
                    html,
                    "<p>{}</p>",
                    escape(
                        &state
                            .actions
                            .get(id)
                            .map(|action| summary_localized(action, l))
                            .unwrap_or_default()
                    )
                );
                if item["can_approve"] == true {
                    let _ = crate::ui_write!(
                        l,
                        html,
                        r#"<a href="{navigation}/actions/{id}">查看并决定</a>"#,
                        r#"<a href="{navigation}/actions/{id}">Review and decide</a>"#
                    );
                }
                if item["can_cancel"] == true {
                    let _ = crate::ui_write!(
                        l,
                        html,
                        r#"{start}<input type="hidden" name="id" value="{id}"><button name="kind" value="cancel">撤回</button></form>"#,
                        r#"{start}<input type="hidden" name="id" value="{id}"><button name="kind" value="cancel">Withdraw</button></form>"#
                    );
                }
            }
        }
        html.push_str(l.pick(
            "</section><section class=\"panel-card\"><h2>正在共享</h2>",
            "</section><section class=\"panel-card\"><h2>Active shares</h2>",
        ));
        let Ok(dir) = app.directory.lock() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let mut count = 0;
        for (r, g) in state.store.shares(actor) {
            let name = dir.account(&r.owner).name();
            let path = format!("/_users/{name}/~{}{}", r.device, r.path);
            let displayed = if r.owner == actor {
                if r.path == "/" {
                    format!("/{}", r.device)
                } else {
                    format!("/{}{}", r.device, r.path)
                }
            } else {
                path.clone()
            };
            let other = dir.account(&g.subject).name();
            let _ = crate::ui_write!(
                l,
                html,
                r#"<p><code>{}</code> → {} · 权限 {}</p>"#,
                r#"<p><code>{}</code> → {} · Permissions {}</p>"#,
                escape(&displayed),
                escape(&other),
                super::format_perm_bits(g.permissions)
            );
            if r.owner == actor {
                let _ = crate::ui_write!(
                    l,
                    html,
                    r#"<a href="{}">管理或撤销</a>"#,
                    r#"<a href="{}">Manage or revoke</a>"#,
                    escape(&browser_access_url(&app, &name, r))
                );
            } else {
                let _ = crate::ui_write!(
                    l,
                    html,
                    r#"{start}<input type="hidden" name="path" value="{}"><button name="kind" value="release">放弃授权</button></form>"#,
                    r#"{start}<input type="hidden" name="path" value="{}"><button name="kind" value="release">Release access</button></form>"#,
                    escape(&path)
                );
            }
            count += 1;
        }
        for (who, r, bits, _) in state.demo.active() {
            for name in demo::NAMES {
                let virtual_id = demo::subject(name, actor);
                let (kind, path) = if who == actor && r.owner == virtual_id {
                    ("release", format!("/_users/{name}{}", r.path))
                } else if who == virtual_id && r.owner == actor {
                    ("revoke", format!("/_hosts/{}{}", r.device, r.path))
                } else {
                    continue;
                };
                let _ = crate::ui_write!(
                    l,
                    html,
                    r#"<p>测试 · {name} · <code>{}</code> · 权限 {}</p>{start}<input type="hidden" name="path" value="{}">"#,
                    r#"<p>Test · {name} · <code>{}</code> · Permissions {}</p>{start}<input type="hidden" name="path" value="{}">"#,
                    escape(&path),
                    super::format_perm_bits(bits),
                    escape(&path)
                );
                if kind == "revoke" {
                    let _ = write!(html, r#"<input type="hidden" name="user" value="{name}">"#);
                }
                let _ = crate::ui_write!(
                    l,
                    html,
                    r#"<button name="kind" value="{kind}">撤销测试授权</button></form>"#,
                    r#"<button name="kind" value="{kind}">Revoke test access</button></form>"#
                );
                count += 1;
            }
        }
        if count == 0 {
            html.push_str(l.pick(
                "<p>暂无有效的个人授权。</p>",
                "<p>No active personal grants.</p>",
            ));
        }
    }
    let path = query.path.as_deref().unwrap_or_default();
    let request = if path.starts_with("/_users/") {
        escape(path)
    } else {
        String::new()
    };
    let invite = if let Some(rest) = path.strip_prefix("/_hosts/") {
        escape(&format!("/{rest}"))
    } else if path.starts_with('/') && !path.starts_with("/_") && path.len() > 1 {
        escape(path)
    } else {
        String::new()
    };
    let mask = l.pick(
        r#"<label>权限（数字 + 符号）<select name="permissions"><option value="r--">4 (r--) — 只读文件</option><option value="r-x">5 (r-x) — 读取、列目录与执行</option><option value="rw-">6 (rw-) — 读写文件</option><option value="rwx">7 (rwx) — 完全权限（读写、列目录与执行）</option></select></label>"#,
        r#"<label>Permissions (octal + symbolic)<select name="permissions"><option value="r--">4 (r--) — Read files only</option><option value="r-x">5 (r-x) — Read, list directories & execute</option><option value="rw-">6 (rw-) — Read & write files</option><option value="rwx">7 (rwx) — Full access (read, write, list & execute)</option></select></label>"#,
    );
    let _ = crate::ui_write!(
        l,
        html,
        r#"</section></div><div class="panel-grid"><section class="panel-card"><h2>申请访问</h2><p>公开测试用户 @demo 和 @guest 提供独立练习，授权持续 10 分钟。真实用户需本人批准。</p>{start}<label>用户或资源路径<input name="path" value="{request}" placeholder="/_users/@demo/hello.txt" required></label>{mask}<label><input type="checkbox" name="select" value="yes">让对方选择资源，只填写用户路径</label><button name="kind" value="request">申请 10 分钟</button></form></section>
    <section class="panel-card"><h2>邀请他人</h2><p>也可直接在「我的资源」中点击任意文件或文件夹右侧的「分享与权限」。最终生效权限受设备本地挂载上限约束（冲突取最严）。</p>{start}<label>我的设备或资源<input name="path" value="{invite}" placeholder="/light/docs" required></label><label>接收人<input name="user" placeholder="@demo" required></label>{mask}<label><input type="checkbox" name="read_sample" value="yes">仅测试用户可选，验证读取文件首字节</label><p>默认只检查元数据，测试用户不会获得文件内容。</p><button name="kind" value="invite">邀请 10 分钟</button></form></section></div>
    <section class="panel-card"><h2>团队目录</h2><div class="panel-grid">{start}<label>团队名<input name="team" required></label><button name="kind" value="team_create">创建团队</button></form>
    {start}<label>团队名<input name="team" required></label><label>成员连接名<input name="user" required></label><label>角色<select name="role"><option value="reader">读者</option><option value="writer">写入者</option></select></label><div class="access-actions"><button name="kind" value="team_add">添加或更改角色</button><button name="kind" value="team_remove">移除</button></div></form></div></section></div>"#,
        r#"</section></div><div class="panel-grid"><section class="panel-card"><h2>Request access</h2><p>Public test users @demo and @guest offer isolated practice with 10-minute grants. Real users must approve personally.</p>{start}<label>User or resource path<input name="path" value="{request}" placeholder="/_users/@demo/hello.txt" required></label>{mask}<label><input type="checkbox" name="select" value="yes">Let the owner select resources; enter only the user path</label><button name="kind" value="request">Request 10 minutes</button></form></section>
    <section class="panel-card"><h2>Invite someone</h2><p>You can also click “Share & access” directly on any file or folder in My Resources. Effective permissions never exceed the local mount ceiling (strictest wins).</p>{start}<label>My device or resource<input name="path" value="{invite}" placeholder="/light/docs" required></label><label>Recipient<input name="user" placeholder="@demo" required></label>{mask}<label><input type="checkbox" name="read_sample" value="yes">Test users only: verify reading the first byte of a file</label><p>Only metadata is checked by default; test users do not receive file contents.</p><button name="kind" value="invite">Invite for 10 minutes</button></form></section></div>
    <section class="panel-card"><h2>Team directories</h2><div class="panel-grid">{start}<label>Team name<input name="team" required></label><button name="kind" value="team_create">Create team</button></form>
    {start}<label>Team name<input name="team" required></label><label>Member connection name<input name="user" required></label><label>Role<select name="role"><option value="reader">Reader</option><option value="writer">Writer</option></select></label><div class="access-actions"><button name="kind" value="team_add">Add or change role</button><button name="kind" value="team_remove">Remove</button></div></form></div></section></div>"#
    );
    let wrapped =
        crate::mounts::shell(browser_page(&app), crate::mounts::Tab::Collaboration, &html);
    document(&app, l.pick("协作审批", "Collaboration"), &wrapped)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WebForm {
    csrf: String,
    kind: String,
    id: Option<String>,
    path: Option<String>,
    user: Option<String>,
    permissions: Option<String>,
    team: Option<String>,
    role: Option<String>,
    select: Option<String>,
    read_sample: Option<String>,
}

pub(super) async fn submit(
    ExtractState(app): ExtractState<Arc<App>>,
    headers: HeaderMap,
    Form(form): Form<WebForm>,
) -> Response {
    let Some(actor) = app.subject(&headers).map(str::to_owned) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !verify_form(&app, &headers, &form.csrf) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(token) = browser_token(&app, &actor, &headers) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if !matches!(
        form.kind.as_str(),
        "cancel"
            | "release"
            | "request"
            | "invite"
            | "revoke"
            | "team_add"
            | "team_create"
            | "team_remove"
    ) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let op = if form.kind == "cancel" {
        "cancel"
    } else {
        "collaboration"
    };
    let role = if form.kind == "team_add" {
        form.role
    } else {
        None
    };
    let action = json!({"kind":form.kind,"team":form.team,"role":role,"permissions":form.permissions,"user":form.user,"select":form.select.as_deref()==Some("yes"),"read_sample":form.read_sample.as_deref()==Some("yes")});
    let query = AccessRequest {
        op: op.into(),
        action: Some(action),
        action_id: form.id,
        path: form.path,
        client: Some(client_key(&token)),
        ..Default::default()
    };
    let target = app.clone();
    let requester = actor.clone();
    match tokio::task::spawn_blocking(move || process(&target, &actor, &query)).await {
        Ok(Ok(value)) => {
            if let Some(id) = value["action_id"].as_str()
                && app.access.lock().is_ok_and(|state| {
                    state
                        .actions
                        .get(id)
                        .is_some_and(|a| requester == a.approver)
                })
            {
                return Redirect::to(&format!("{}/actions/{id}", prefix(&app))).into_response();
            }
            Redirect::to(&format!("{}/collaboration", prefix(&app))).into_response()
        }
        _ => failure(
            &app,
            StatusCode::BAD_REQUEST,
            "请检查用户、设备路径和权限。指定真实用户的资源时，请在设备名前加 ~。",
        ),
    }
}
