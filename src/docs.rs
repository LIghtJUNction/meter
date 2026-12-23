//! Markdown documents stored in a configured GitHub repository.

use std::{collections::BTreeSet, path::PathBuf, sync::Arc};

#[path = "docs-git.rs"]
mod git;

use axum::{
    Form, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header},
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use math_core::{LatexToMathML, MathCoreConfig, MathDisplay, MaxExpansions};
use pulldown_cmark::{Event, Options, Parser, Tag};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{App, IO_TIMEOUT, Result, http_client, manage::escape, site};

const MAX_DOCUMENT: usize = 64 * 1024;
const MAX_RESPONSE: usize = 2 * 1024 * 1024;

pub(super) const HOSTED_PAGE: &str = "/ssmcp/docs";
pub(super) const IDENTITY_FLOW: &str = "documentation-web";

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Backend {
    #[default]
    GithubRest,
    GitSsh,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    #[serde(default)]
    backend: Backend,
    repository: String,
    branch: String,
    content_root: String,
    token_env: Option<String>,
    ssh_key_file: Option<PathBuf>,
    known_hosts_file: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
    #[serde(default = "default_locale")]
    default_locale: String,
    #[serde(default = "default_locales")]
    locales: Vec<String>,
}

fn default_locale() -> String {
    "zh-CN".into()
}

fn default_locales() -> Vec<String> {
    vec!["zh-CN".into(), "en".into()]
}

fn component(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn slug(value: &str) -> Option<&str> {
    let value = value.strip_suffix(".md").unwrap_or(value);
    component(value, 80).then_some(value)
}

impl Config {
    fn validate(&self) -> Result<()> {
        let repository: Vec<_> = self.repository.split('/').collect();
        if repository.len() != 2
            || repository.iter().any(|part| {
                part.is_empty()
                    || part.len() > 100
                    || matches!(*part, "." | "..")
                    || !part.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
                    })
            })
            || self.branch.is_empty()
            || self.branch.len() > 200
            || self.branch.trim() != self.branch
            || self.branch.chars().any(char::is_control)
            || self.content_root.len() > 240
            || !self.content_root.split('/').all(|part| component(part, 80))
            || self.locales.is_empty()
            || self.locales.len() > 16
            || self.locales.iter().any(|locale| !component(locale, 35))
            || self.locales.iter().collect::<BTreeSet<_>>().len() != self.locales.len()
            || !self.locales.contains(&self.default_locale)
        {
            return Err(
                "invalid docs repository, branch, content_root, token_env or locales".into(),
            );
        }
        match self.backend {
            Backend::GithubRest => {
                if !self.token_env.as_deref().is_some_and(|value| {
                    !value.is_empty()
                        && value.bytes().enumerate().all(|(index, byte)| {
                            byte == b'_'
                                || byte.is_ascii_alphabetic()
                                || (index > 0 && byte.is_ascii_digit())
                        })
                }) || self.ssh_key_file.is_some()
                    || self.known_hosts_file.is_some()
                    || self.cache_dir.is_some()
                {
                    return Err("docs.github_rest requires token_env and rejects SSH fields".into());
                }
            }
            Backend::GitSsh => {
                if self.token_env.is_some()
                    || self.ssh_key_file.is_none()
                    || self.known_hosts_file.is_none()
                    || self.cache_dir.is_none()
                    || !git::valid_branch(&self.branch)
                {
                    return Err("docs.git_ssh requires a valid Git branch and ssh_key_file, known_hosts_file, cache_dir; token_env is not allowed".into());
                }
            }
        }
        Ok(())
    }

    fn content_url(&self, locale: &str, name: Option<&str>) -> ApiResult<reqwest::Url> {
        if !self.locales.iter().any(|allowed| allowed == locale)
            || name.is_some_and(|name| !component(name, 80))
        {
            return Err(Failure::Invalid);
        }
        let mut url = reqwest::Url::parse("https://api.github.com").expect("static GitHub URL");
        {
            let mut path = url.path_segments_mut().expect("HTTPS URL has a path");
            path.push("repos");
            path.extend(self.repository.split('/'));
            path.push("contents");
            path.extend(self.content_root.split('/'));
            path.push(locale);
            if let Some(name) = name {
                path.push(&format!("{name}.md"));
            }
        }
        Ok(url)
    }
}

pub(super) struct Repository {
    config: Config,
    storage: Storage,
    writes: tokio::sync::Mutex<()>,
}

enum Storage {
    GithubRest {
        client: reqwest::Client,
        token: String,
        #[cfg(test)]
        test_origin: Option<reqwest::Url>,
    },
    GitSsh(git::Repository),
}

#[derive(Clone, Copy, Debug)]
enum Failure {
    Invalid,
    NotFound,
    Conflict,
    Unavailable,
    Uncertain,
}

type ApiResult<T> = std::result::Result<T, Failure>;

#[derive(Deserialize)]
struct Entry {
    name: String,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
struct FileContent {
    #[serde(rename = "type")]
    kind: String,
    encoding: String,
    size: usize,
    sha: String,
    content: String,
}

struct Document {
    sha: String,
    markdown: String,
}

#[derive(Deserialize)]
struct Saved {
    commit: Revision,
}

#[derive(Deserialize)]
struct Revision {
    sha: String,
}

fn valid_sha(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

impl Repository {
    fn client_builder() -> reqwest::ClientBuilder {
        http_client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(IO_TIMEOUT)
            .connect_timeout(IO_TIMEOUT)
            .user_agent("SSMCP-documentation")
            .retry(reqwest::retry::never())
    }

    pub(super) fn open(config: Option<&Config>) -> Result<Option<Self>> {
        let Some(config) = config else {
            return Ok(None);
        };
        config.validate()?;
        let storage = match config.backend {
            Backend::GithubRest => Storage::GithubRest {
                client: Self::client_builder().build()?,
                token: crate::token(
                    config
                        .token_env
                        .as_deref()
                        .expect("validated token environment"),
                )?,
                #[cfg(test)]
                test_origin: None,
            },
            Backend::GitSsh => Storage::GitSsh(git::Repository::open(config)?),
        };
        Ok(Some(Self {
            config: config.clone(),
            storage,
            writes: tokio::sync::Mutex::new(()),
        }))
    }

    fn request(&self, method: reqwest::Method, url: reqwest::Url) -> reqwest::RequestBuilder {
        let Storage::GithubRest {
            client,
            token,
            #[cfg(test)]
            test_origin,
        } = &self.storage
        else {
            unreachable!("REST requests use only the GitHub REST backend");
        };
        #[cfg(test)]
        let url = if let Some(origin) = test_origin {
            let mut redirected = origin.clone();
            redirected.set_path(url.path());
            redirected.set_query(url.query());
            redirected
        } else {
            url
        };
        client
            .request(method, url)
            .bearer_auth(token)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
    }

    async fn get<T: DeserializeOwned>(&self, locale: &str, name: Option<&str>) -> ApiResult<T> {
        let mut url = self.config.content_url(locale, name)?;
        url.query_pairs_mut()
            .append_pair("ref", &self.config.branch);
        let response = self
            .request(reqwest::Method::GET, url)
            .send()
            .await
            .map_err(|_| Failure::Unavailable)?;
        decode(response).await
    }

    async fn list(&self, locale: &str) -> ApiResult<Vec<String>> {
        self.config.content_url(locale, None)?;
        if let Storage::GitSsh(git) = &self.storage {
            let _operation = tokio::time::timeout(IO_TIMEOUT, self.writes.lock())
                .await
                .map_err(|_| Failure::Unavailable)?;
            return git.list(&self.config, locale).await;
        }
        let entries: Vec<Entry> = self.get(locale, None).await?;
        let mut names: Vec<_> = entries
            .into_iter()
            .filter(|entry| entry.kind == "file" && entry.name.ends_with(".md"))
            .filter_map(|entry| slug(&entry.name).map(str::to_owned))
            .collect();
        names.sort();
        Ok(names)
    }

    async fn document(&self, locale: &str, name: &str) -> ApiResult<Document> {
        self.config.content_url(locale, Some(name))?;
        if let Storage::GitSsh(git) = &self.storage {
            let _operation = tokio::time::timeout(IO_TIMEOUT, self.writes.lock())
                .await
                .map_err(|_| Failure::Unavailable)?;
            return git.document(&self.config, locale, name).await;
        }
        let file: FileContent = self.get(locale, Some(name)).await?;
        if file.kind != "file"
            || file.encoding != "base64"
            || file.size > MAX_DOCUMENT
            || !valid_sha(&file.sha)
        {
            return Err(Failure::Unavailable);
        }
        let encoded: Vec<_> = file
            .content
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect();
        let bytes = data_encoding::BASE64
            .decode(&encoded)
            .map_err(|_| Failure::Unavailable)?;
        if bytes.len() > MAX_DOCUMENT {
            return Err(Failure::Unavailable);
        }
        Ok(Document {
            sha: file.sha,
            markdown: String::from_utf8(bytes).map_err(|_| Failure::Unavailable)?,
        })
    }

    async fn save(&self, locale: &str, form: &EditForm, subject: &str) -> ApiResult<String> {
        if !valid_form(form) {
            return Err(Failure::Invalid);
        }
        let url = self.config.content_url(locale, Some(&form.slug))?;
        if let Storage::GitSsh(git) = &self.storage {
            let _operation = tokio::time::timeout(IO_TIMEOUT, self.writes.lock())
                .await
                .map_err(|_| Failure::Unavailable)?;
            return git.save(&self.config, locale, form, subject).await;
        }
        let payload = commit_payload(&self.config.branch, locale, form, subject);
        let body = serde_json::to_vec(&payload).map_err(|_| Failure::Invalid)?;
        // GitHub recommends serializing Contents API writes. The blob SHA also
        // protects edits made concurrently through other server instances.
        let _write = self.writes.lock().await;
        let response = self
            .request(reqwest::Method::PUT, url)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|_| Failure::Uncertain)?;
        let may_have_committed =
            response.status().is_success() || response.status().is_server_error();
        let saved: Saved = decode(response).await.map_err(|failure| {
            if may_have_committed {
                Failure::Uncertain
            } else {
                failure
            }
        })?;
        if !valid_sha(&saved.commit.sha) {
            return Err(Failure::Uncertain);
        }
        Ok(saved.commit.sha)
    }
}

async fn decode<T: DeserializeOwned>(mut response: reqwest::Response) -> ApiResult<T> {
    if !response.status().is_success() {
        return Err(match response.status() {
            StatusCode::NOT_FOUND => Failure::NotFound,
            StatusCode::CONFLICT | StatusCode::UNPROCESSABLE_ENTITY => Failure::Conflict,
            _ => Failure::Unavailable,
        });
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Failure::Unavailable)? {
        if chunk.len() > MAX_RESPONSE.saturating_sub(bytes.len()) {
            return Err(Failure::Unavailable);
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| Failure::Unavailable)
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct View {
    edit: bool,
    new: bool,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct EditForm {
    slug: String,
    content: String,
    message: String,
    #[serde(default)]
    sha: String,
    #[serde(default)]
    confirm: String,
}

fn valid_form(form: &EditForm) -> bool {
    component(&form.slug, 80)
        && !form.content.trim().is_empty()
        && form.content.len() <= MAX_DOCUMENT
        && !form.content.contains('\0')
        && !form.message.trim().is_empty()
        && form.message.chars().count() <= 120
        && !form.message.chars().any(char::is_control)
        && (form.sha.is_empty() || valid_sha(&form.sha))
        && form.confirm == "commit"
}

#[derive(Serialize)]
struct CommitPayload<'a> {
    branch: &'a str,
    message: String,
    content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha: Option<&'a str>,
}

fn commit_payload<'a>(
    branch: &'a str,
    locale: &str,
    form: &'a EditForm,
    subject: &str,
) -> CommitPayload<'a> {
    CommitPayload {
        branch,
        message: commit_message(locale, form, subject),
        content: data_encoding::BASE64.encode(form.content.as_bytes()),
        sha: (!form.sha.is_empty()).then_some(form.sha.as_str()),
    }
}

fn commit_message(locale: &str, form: &EditForm, subject: &str) -> String {
    format!(
        "docs: {} ({locale}/{})\n\nSubmitted through SSMCP by account {subject}.",
        form.message.trim(),
        form.slug,
    )
}

pub(super) fn routes() -> Router<Arc<App>> {
    let mut router = Router::new();
    for base in ["/docs", "/ssmcp/docs"] {
        router = router
            .route(base, get(start))
            .route(&format!("{base}/"), get(start))
            .route(&format!("{base}/{{locale}}"), get(index).post(save))
            .route(&format!("{base}/{{locale}}/{{slug}}"), get(document));
    }
    router
        .route("/ssmcp/docs/_/login", get(crate::mcp_oauth::docs_login))
        .layer(DefaultBodyLimit::max(MAX_DOCUMENT * 3 + 4096))
}

fn base(uri: &Uri) -> &'static str {
    if uri.path().starts_with("/ssmcp/docs") {
        "/ssmcp/docs"
    } else {
        "/docs"
    }
}

fn origin_matches(headers: &HeaderMap, expected: &str) -> bool {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    origins
        .next()
        .is_some_and(|origin| origin.as_bytes() == expected.as_bytes())
        && origins.next().is_none()
}

fn text<'a>(locale: &str, chinese: &'a str, english: &'a str) -> &'a str {
    if locale.starts_with("zh") {
        chinese
    } else {
        english
    }
}

fn page(locale: &str, base: &str, title: &str, body: &str) -> Response {
    let layout = if base.starts_with("/ssmcp/") {
        site::Layout::HostedOAuth
    } else {
        site::Layout::Account
    };
    let mut response = site::localized_document(
        site::Locale::from_tag(locale),
        title,
        layout,
        &format!(
            r#"<div class="documentation" lang="{}">{body}</div>"#,
            escape(locale)
        ),
    )
    .into_response();
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; img-src 'self' https:; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    response
}

fn unavailable(base: &str) -> Response {
    let mut response = page(
        "zh-CN",
        base,
        "文档尚未配置",
        "<h1>文档尚未配置</h1><p>管理员需要配置文档仓库、分支、目录和独立的 GitHub 凭据。</p><p lang=\"en\">Documentation is not configured. Set the repository, branch, content directory and dedicated GitHub credential.</p>",
    );
    *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    response
}

fn failure_message(locale: &str, failure: Failure) -> &'static str {
    match failure {
        Failure::Invalid => text(
            locale,
            "请检查文档名称、提交说明和正文。正文最多 64 KiB。",
            "Check the document name, commit message and content. Documents are limited to 64 KiB.",
        ),
        Failure::NotFound => text(
            locale,
            "未找到文档或目录，请检查所选语言和仓库配置。",
            "The document or directory was not found. Check the selected language and repository configuration.",
        ),
        Failure::Conflict => text(
            locale,
            "GitHub 拒绝了提交，文件可能已被修改或已存在。请打开最新版核对后重新编辑；你的草稿保留在下方。",
            "GitHub rejected the commit. The file may have changed or already exist. Open the current version before editing again; your draft is preserved below.",
        ),
        Failure::Unavailable => text(
            locale,
            "暂时无法访问文档仓库，请检查仓库配置、访问权限和网络后重试。",
            "The documentation repository is unavailable. Check its configuration, permissions and network connection.",
        ),
        Failure::Uncertain => text(
            locale,
            "GitHub 尚未返回确定的提交结果。请先到仓库核对，再决定是否重试；你的草稿保留在下方。",
            "GitHub did not return a confirmed commit result. Check the repository before retrying; your draft is preserved below.",
        ),
    }
}

fn failure_status(failure: Failure) -> StatusCode {
    match failure {
        Failure::Invalid => StatusCode::BAD_REQUEST,
        Failure::NotFound => StatusCode::NOT_FOUND,
        Failure::Conflict => StatusCode::CONFLICT,
        Failure::Unavailable | Failure::Uncertain => StatusCode::BAD_GATEWAY,
    }
}

fn navigation(
    repo: &Repository,
    locale: &str,
    base: &str,
    name: Option<&str>,
    signed_in: bool,
) -> String {
    let mut html = format!(
        r#"<nav class="account-nav docs-nav" aria-label="{}"><a href="{base}/{locale}">{}</a>"#,
        text(locale, "文档导航", "Documentation navigation"),
        text(locale, "文档", "Documents"),
    );
    for language in &repo.config.locales {
        let suffix = name.map_or_else(String::new, |name| format!("/{name}"));
        html.push_str(&format!(
            r#"<a href="{base}/{language}{suffix}" lang="{language}" hreflang="{language}">{language}</a>"#,
        ));
    }
    if base == HOSTED_PAGE && crate::skills::enabled() {
        html.push_str(&format!(
            r#"<a href="{}">AGENTS.md</a><a href="{}">{}</a>"#,
            crate::skills::HOSTED_RAW,
            crate::skills::HOSTED_EDIT,
            text(locale, "管理员编辑 AGENTS.md", "Admin edit AGENTS.md")
        ));
    }
    if signed_in {
        if let Some(name) = name {
            html.push_str(&format!(
                r#"<a href="{base}/{locale}/{name}?edit=true">{}</a>"#,
                text(locale, "编辑", "Edit")
            ));
        }
        html.push_str(&format!(
            r#"<a href="{base}/{locale}?new=true">{}</a>"#,
            text(locale, "新建文档", "New document")
        ));
    }
    if !signed_in {
        html.push_str(&format!(
            r#"<a href="{base}/{locale}?new=true">{}</a>"#,
            text(locale, "登录后编辑", "Sign in to edit")
        ));
    }
    html.push_str("</nav>");
    html
}

fn denied(app: &App, locale: &str, base: &str, status: StatusCode) -> Response {
    let login_path = if base == HOSTED_PAGE {
        "/ssmcp/docs/_/login"
    } else {
        app.github.login_path()
    };
    let body = if status == StatusCode::UNAUTHORIZED {
        format!(
            r#"<h1>{}</h1><p><a href="{}">{}</a></p>"#,
            text(locale, "登录后编辑文档", "Sign in to edit documents"),
            escape(login_path),
            text(locale, "登录", "Sign in")
        )
    } else {
        format!(
            "<h1>{}</h1><p>{}</p>",
            text(locale, "提交未完成", "Submission rejected"),
            text(
                locale,
                "请从本站的文档编辑页面提交。",
                "Submit from this site's documentation editor."
            )
        )
    };
    let mut response = page(locale, base, text(locale, "文档", "Documents"), &body);
    *response.status_mut() = status;
    response
}

async fn start(State(app): State<Arc<App>>, uri: Uri, headers: HeaderMap) -> Response {
    let base = base(&uri);
    let Some(repo) = &app.docs else {
        return unavailable(base);
    };
    let locale = if base == "/docs" && headers.contains_key(header::ACCEPT_LANGUAGE) {
        let preferred = site::Locale::from_headers(&headers);
        repo.config
            .locales
            .iter()
            .find(|candidate| candidate.starts_with(preferred.pick("zh", "en")))
            .unwrap_or(&repo.config.default_locale)
    } else {
        &repo.config.default_locale
    };
    Redirect::to(&format!("{base}/{locale}")).into_response()
}

async fn index(
    State(app): State<Arc<App>>,
    uri: Uri,
    Path(locale): Path<String>,
    Query(view): Query<View>,
    headers: HeaderMap,
) -> Response {
    let base = base(&uri);
    let Some(repo) = &app.docs else {
        return unavailable(base);
    };
    if repo.config.content_url(&locale, None).is_err() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let signed_in = app.subject(&headers).is_some();
    if view.new {
        if !signed_in {
            return denied(&app, &locale, base, StatusCode::UNAUTHORIZED);
        }
        return editor(repo, &locale, base, &EditForm::default(), None);
    }
    let mut html = format!(
        "<h1>{}</h1>{}",
        text(&locale, "文档", "Documents"),
        navigation(repo, &locale, base, None, signed_in)
    );
    match repo.list(&locale).await {
        Ok(names) => {
            if names.is_empty() {
                html.push_str(&format!(
                    "<p>{}</p>",
                    text(
                        &locale,
                        "当前语言下暂无文档。",
                        "There are no documents in this language yet."
                    )
                ));
            }
            html.push_str("<ul class=\"docs-list\">");
            for name in names {
                html.push_str(&format!(
                    r#"<li><a href="{base}/{locale}/{name}">{}</a></li>"#,
                    escape(&name.replace('-', " "))
                ));
            }
            html.push_str("</ul>");
            page(&locale, base, text(&locale, "文档", "Documents"), &html)
        }
        Err(error) => {
            html.push_str(&format!("<p>{}</p>", failure_message(&locale, error)));
            let mut response = page(&locale, base, text(&locale, "文档", "Documents"), &html);
            *response.status_mut() = failure_status(error);
            response
        }
    }
}

async fn document(
    State(app): State<Arc<App>>,
    uri: Uri,
    Path((locale, name)): Path<(String, String)>,
    Query(view): Query<View>,
    headers: HeaderMap,
) -> Response {
    let base = base(&uri);
    let Some(repo) = &app.docs else {
        return unavailable(base);
    };
    let Some(name) = slug(&name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if repo.config.content_url(&locale, Some(name)).is_err() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let signed_in = app.subject(&headers).is_some();
    if view.edit && !signed_in {
        return denied(&app, &locale, base, StatusCode::UNAUTHORIZED);
    }
    match repo.document(&locale, name).await {
        Ok(document) if view.edit => editor(
            repo,
            &locale,
            base,
            &EditForm {
                slug: name.into(),
                content: document.markdown,
                sha: document.sha,
                ..EditForm::default()
            },
            None,
        ),
        Ok(document) => page(
            &locale,
            base,
            name,
            &format!(
                "{}<article>{}</article>",
                navigation(repo, &locale, base, Some(name), signed_in),
                render_markdown(&document.markdown),
            ),
        ),
        Err(error) => {
            let mut response = page(
                &locale,
                base,
                text(&locale, "文档", "Documents"),
                &format!(
                    "{}<p>{}</p>",
                    navigation(repo, &locale, base, None, signed_in),
                    failure_message(&locale, error)
                ),
            );
            *response.status_mut() = failure_status(error);
            response
        }
    }
}

fn editor(
    repo: &Repository,
    locale: &str,
    base: &str,
    form: &EditForm,
    error: Option<Failure>,
) -> Response {
    let title = text(locale, "编辑文档", "Edit document");
    let mut html = format!(
        "<h1>{title}</h1>{}",
        navigation(repo, locale, base, None, true)
    );
    if let Some(error) = error {
        html.push_str(&format!(
            r#"<p role="alert">{}</p>"#,
            failure_message(locale, error)
        ));
        if component(&form.slug, 80) {
            html.push_str(&format!(
                r#"<p><a href="{base}/{locale}/{}" target="_blank" rel="noopener">{}</a></p>"#,
                escape(&form.slug),
                text(
                    locale,
                    "在新标签页查看最新版",
                    "Open the current version in a new tab"
                )
            ));
        }
    }
    let name = escape(&form.slug);
    let content = escape(&form.content);
    let sha = escape(&form.sha);
    let message = escape(&form.message);
    let readonly = if form.sha.is_empty() { "" } else { " readonly" };
    html.push_str(&format!(
        r#"<p class="intro">{}</p><form method="post" action="{base}/{locale}">
<input type="hidden" name="sha" value="{sha}">
<label>{}<input name="slug" value="{name}" pattern="[A-Za-z0-9][A-Za-z0-9_-]{{0,79}}" maxlength="80" required{readonly}></label>
<label>{}<textarea name="content" rows="24" maxlength="65536" required spellcheck="false">{content}</textarea></label>
<label>{}<input name="message" value="{message}" maxlength="120" required></label>
<button name="confirm" value="commit">{}</button>
</form>"#,
        text(locale, "文档公开展示。提交后会直接写入配置的 GitHub 分支，并记录你的账号。支持 Markdown，正文最多 64 KiB。", "Documents are public. Submitting commits directly to the configured GitHub branch and records your account. Markdown is supported; the content limit is 64 KiB."),
        text(locale, "文档名称（字母、数字、- 或 _）", "Document name (letters, numbers, - or _)"),
        text(locale, "Markdown 正文", "Markdown content"),
        text(locale, "提交说明", "Commit message"),
        text(locale, "提交到 GitHub", "Commit to GitHub"),
    ));
    let mut response = page(locale, base, title, &html);
    if let Some(error) = error {
        *response.status_mut() = failure_status(error);
    }
    response
}

async fn save(
    State(app): State<Arc<App>>,
    uri: Uri,
    Path(locale): Path<String>,
    headers: HeaderMap,
    Form(form): Form<EditForm>,
) -> Response {
    let base = base(&uri);
    let Some(subject) = app.subject(&headers) else {
        return denied(&app, &locale, base, StatusCode::UNAUTHORIZED);
    };
    if !crate::mcp_oauth::browser_definition(&app, &headers, &uri)
        .is_some_and(|(origin, _)| origin_matches(&headers, origin))
    {
        return denied(&app, &locale, base, StatusCode::FORBIDDEN);
    }
    let Some(repo) = &app.docs else {
        return unavailable(base);
    };
    if repo.config.content_url(&locale, None).is_err() {
        return StatusCode::NOT_FOUND.into_response();
    }
    match repo.save(&locale, &form, subject).await {
        Ok(commit) => {
            let location = format!("{base}/{locale}/{}", form.slug);
            let commit_url = format!(
                "https://github.com/{}/commit/{commit}",
                repo.config.repository
            );
            page(
                &locale,
                base,
                text(&locale, "已提交", "Committed"),
                &format!(
                    r#"<h1>{}</h1><p>{} <a href="{}"><code>{}</code></a></p><p><a href="{}">{}</a></p>"#,
                    text(&locale, "已提交", "Committed"),
                    text(&locale, "GitHub 提交", "GitHub commit"),
                    escape(&commit_url),
                    &commit[..7],
                    escape(&location),
                    text(&locale, "查看文档", "Read document"),
                ),
            )
        }
        Err(error) => editor(repo, &locale, base, &form, Some(error)),
    }
}

fn safe_url(value: &str, image: bool) -> bool {
    if value.trim() != value || value.chars().any(char::is_control) || value.starts_with("//") {
        return false;
    }
    match reqwest::Url::parse(value) {
        Ok(url) => {
            matches!(url.scheme(), "https") || (!image && matches!(url.scheme(), "http" | "mailto"))
        }
        Err(_) => {
            !value.starts_with('\\')
                && !value
                    .split(['/', '?', '#'])
                    .next()
                    .unwrap_or("")
                    .contains(':')
        }
    }
}

fn safe_mathml(markup: &str) -> bool {
    if markup.len() > 64 * 1024 || markup.contains("<!") || markup.contains("<?") {
        return false;
    }
    let options = roxmltree::ParsingOptions {
        allow_dtd: false,
        nodes_limit: 4096,
        entity_resolver: None,
    };
    let Ok(document) = roxmltree::Document::parse_with_options(markup, options) else {
        return false;
    };
    if document.root_element().tag_name().name() != "math" {
        return false;
    }
    document.descendants().all(|node| {
        if node.is_root() || node.is_text() {
            return true;
        }
        let tag = node.tag_name();
        node.is_element()
            && tag
                .namespace()
                .is_none_or(|ns| ns == "http://www.w3.org/1998/Math/MathML")
            && [
                "math",
                "mrow",
                "mi",
                "mn",
                "mo",
                "mtext",
                "ms",
                "mspace",
                "msup",
                "msub",
                "msubsup",
                "munder",
                "mover",
                "munderover",
                "mfrac",
                "msqrt",
                "mroot",
                "mtable",
                "mtr",
                "mtd",
                "mstyle",
                "mpadded",
                "mphantom",
                "menclose",
            ]
            .contains(&tag.name())
            && node.attributes().all(|attribute| {
                attribute.namespace().is_none()
                    && [
                        "display",
                        "mathvariant",
                        "displaystyle",
                        "scriptlevel",
                        "lspace",
                        "rspace",
                        "stretchy",
                        "fence",
                        "separator",
                        "accent",
                        "accentunder",
                        "movablelimits",
                        "symmetric",
                        "maxsize",
                        "minsize",
                        "largeop",
                        "form",
                        "width",
                        "height",
                        "depth",
                        "rowspan",
                        "columnspan",
                        "align",
                        "columnalign",
                        "rowalign",
                        "rowspacing",
                        "columnspacing",
                        "columnwidth",
                        "notation",
                        "voffset",
                        "linethickness",
                        "bevelled",
                    ]
                    .contains(&attribute.name())
            })
    })
}

fn render_math(converter: &LatexToMathML, source: &str, display: MathDisplay) -> String {
    let (class, delimiter) = match display {
        MathDisplay::Inline => ("math-inline", "$"),
        MathDisplay::Block => ("math-display", "$$"),
    };
    // Bound recursive parsing before accepting any output as HTML.
    if source.len() <= 8 * 1024
        && source
            .chars()
            .filter(|ch| !ch.is_ascii_alphanumeric() && !ch.is_whitespace())
            .count()
            <= 128
        && let Ok(rendered) = converter.convert_with_local_state(source, display)
    {
        let mathml = rendered
            .mathml
            .replace("&ApplyFunction;", "&#x2061;")
            .replace("&InvisibleTimes;", "&#x2062;");
        if safe_mathml(&mathml) {
            return format!("<span class=\"{class}\">{mathml}</span>");
        }
    }
    format!(
        "<code class=\"{class} math-error\">{delimiter}{}{delimiter}</code>",
        escape(source),
    )
}

fn render_markdown(markdown: &str) -> String {
    let options = Options::ENABLE_TABLES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS
        | Options::ENABLE_MATH;
    let config = MathCoreConfig {
        max_expansions: MaxExpansions(0),
        ..MathCoreConfig::default()
    };
    let math = LatexToMathML::new(config, vec![])
        .expect("the default math configuration has no custom commands");
    let events = Parser::new_ext(markdown, options).map(|event| match event {
        Event::Html(raw) | Event::InlineHtml(raw) => Event::Text(raw),
        Event::InlineMath(source) => {
            Event::InlineHtml(render_math(&math, &source, MathDisplay::Inline).into())
        }
        Event::DisplayMath(source) => {
            Event::Html(render_math(&math, &source, MathDisplay::Block).into())
        }
        Event::Start(Tag::Link {
            link_type,
            dest_url,
            title,
            id,
        }) => Event::Start(Tag::Link {
            link_type,
            dest_url: if safe_url(&dest_url, false) {
                dest_url
            } else {
                "#".into()
            },
            title,
            id,
        }),
        Event::Start(Tag::Image {
            link_type,
            dest_url,
            title,
            id,
        }) => Event::Start(Tag::Image {
            link_type,
            dest_url: if safe_url(&dest_url, true) {
                dest_url
            } else {
                "#".into()
            },
            title,
            id,
        }),
        event => event,
    });
    let mut html = String::new();
    pulldown_cmark::html::push_html(&mut html, events);
    html
}

#[cfg(test)]
mod tests {
    use super::*;
    include!("docs-http-tests.rs");

    fn config() -> Config {
        Config {
            repository: "example/documentation".into(),
            branch: "docs/main".into(),
            content_root: "public/docs".into(),
            backend: Backend::GithubRest,
            token_env: Some("DOCUMENTATION_GITHUB_TOKEN".into()),
            ssh_key_file: None,
            known_hosts_file: None,
            cache_dir: None,
            default_locale: "zh-CN".into(),
            locales: default_locales(),
        }
    }

    #[test]
    fn document_paths_stay_under_the_configured_root() {
        let config = config();
        config.validate().unwrap();
        assert_eq!(
            config
                .content_url("en", Some("start-here"))
                .unwrap()
                .as_str(),
            "https://api.github.com/repos/example/documentation/contents/public/docs/en/start-here.md"
        );
        for name in ["../outside", ".github", "x/y", "x%2fy", "x.yml", "x\\y", ""] {
            assert!(config.content_url("en", Some(name)).is_err(), "{name}");
        }
        assert!(config.content_url("../../workflows", Some("x")).is_err());
        assert!(config.content_url("unknown", Some("x")).is_err());
        assert_eq!(slug("start-here.md"), Some("start-here"));
    }

    #[test]
    fn configuration_rejects_escaping_roots_and_missing_languages() {
        for root in [
            "",
            "/docs",
            "../docs",
            "docs/../other",
            "docs//en",
            ".github/workflows",
        ] {
            let mut config = config();
            config.content_root = root.into();
            assert!(config.validate().is_err(), "{root}");
        }
        let mut config = config();
        config.default_locale = "fr".into();
        assert!(config.validate().is_err());
    }

    #[test]
    fn markdown_renders_structure_without_active_html_or_unsafe_links() {
        let html = render_markdown(
            "# Title\n\n**bold** and `code`.\n\n<script>alert(1)</script>\n\n<img src=x onerror=alert(1)>\n\n[unsafe](javascript:alert%281%29)\n\n[encoded](java&#x73;cript:alert%281%29)\n\n![image](data:text/html,example)\n",
        );
        assert!(html.contains("<h1>Title</h1>"));
        assert!(html.contains("<strong>bold</strong>"));
        assert!(html.contains("<code>code</code>"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("<script"));
        assert!(!html.contains("<img src=\"x\""));
        assert!(!html.contains("href=\"javascript:"));
        assert!(!html.contains("src=\"data:"));
        for value in [
            "javascript:alert(1)",
            "data:text/html,x",
            "vbscript:foo",
            "\tjavascript:foo",
            "//example.com",
            "\\example.com",
        ] {
            assert!(!safe_url(value, false), "{value}");
        }
        assert!(safe_url("https://example.com/docs", true));
        assert!(safe_url("getting-started.md#install", false));
    }

    #[test]
    fn markdown_renders_inline_and_display_formulas_as_mathml() {
        let html = render_markdown(
            r"Inline: $E = mc^2$

Display: $$ \sum_{i=1}^{n} i = \frac{n(n+1)}{2} $$
",
        );
        assert_eq!(html.matches("<math").count(), 2, "{html}");
        for expected in [
            "class=\"math-inline\"",
            "class=\"math-display\"",
            "display=\"block\"",
            "<msup>",
            "<munderover>",
            "<mfrac>",
        ] {
            assert!(html.contains(expected), "missing {expected}: {html}");
        }
        assert!(!html.contains("$E"));
        assert!(!html.contains("\\frac"));
    }

    #[test]
    fn markdown_preserves_code_and_escaped_dollar_signs() {
        let html = render_markdown(
            r"Prices: \$5 and \$10.

`$E = mc^2$`

```tex
$$ \frac{1}{2} $$
```
",
        );
        assert!(!html.contains("<math"), "{html}");
        assert!(html.contains("Prices: $5 and $10."));
        assert!(html.contains("<code>$E = mc^2$</code>"));
        assert!(html.contains("$$ \\frac{1}{2} $$"));
    }

    #[test]
    fn markdown_keeps_invalid_formulas_readable_and_escaped() {
        let html = render_markdown(r"Before $\frac{1}$ after.");
        assert!(html.contains("math-error"), "{html}");
        assert!(html.contains("$\\frac{1}$"), "{html}");
        assert!(html.contains("Before ") && html.contains(" after."));
        let escaped = render_markdown("$$\n\\frac{1}{<img src=x onerror=alert(1)>\n$$");
        assert!(escaped.contains("&lt;img"), "{escaped}");
        assert!(!escaped.contains("<img"));
    }

    #[test]
    fn markdown_math_does_not_introduce_active_html() {
        let html = render_markdown(
            r"$\text{<script>alert(1)</script>}$

$\href{javascript:alert(1)}{<img src=x onerror=alert(1)>}$

$\operatorname{<img src='x' onerror='alert(1)'/>}$

$$
\sqrt\operatorname{<script>probe</script>}
$$
",
        );
        assert!(html.contains("&lt;script&gt;"), "{html}");
        assert!(html.contains("math-error"), "{html}");
        for active in ["<script", "<img", "href=\"javascript:", "<a "] {
            assert!(!html.contains(active), "{active}: {html}");
        }
    }

    #[test]
    fn markdown_math_renders_functions_without_html_entity_resolution() {
        let html = render_markdown(r"$\sin x + \log x$ and $\sqrt{x} < 2$");
        assert_eq!(html.matches("<math").count(), 2, "{html}");
        assert!(!html.contains("math-error"), "{html}");
        assert!(html.contains("&#x2061;"), "{html}");
    }

    #[test]
    fn mathml_accepts_only_passive_math_elements() {
        assert!(safe_mathml(
            "<math><mfrac><mn>1</mn><mn>2</mn></mfrac></math>"
        ));
        for markup in [
            "<math><mtext><script>alert(1)</script></mtext></math>",
            "<math><mi onclick='alert(1)'>x</mi></math>",
            "<math><mi style='position:fixed'>x</mi></math>",
            "<math><mi href='javascript:alert(1)'>x</mi></math>",
            "<math><mi xmlns='http://www.w3.org/1999/xhtml'>x</mi></math>",
            "<math><annotation-xml encoding='text/html'><img/></annotation-xml></math>",
            "<!DOCTYPE math [<!ENTITY x 'bad'>]><math><mi>&x;</mi></math>",
            "<?test bad?><math><mi>x</mi></math>",
        ] {
            assert!(!safe_mathml(markup), "{markup}");
        }
    }

    #[test]
    fn markdown_math_bounds_recursive_input_and_disables_macros() {
        let nested = format!("${}x$", "\\sqrt ".repeat(129));
        let oversized = format!("${}$", "x".repeat(8193));
        let parentheses = format!("${}x{}$", "(".repeat(129), ")".repeat(129));
        for source in [
            nested.as_str(),
            oversized.as_str(),
            parentheses.as_str(),
            r"$\def\a{x}\a$",
        ] {
            let html = render_markdown(source);
            assert!(html.contains("math-error"), "{html}");
            assert!(!html.contains("<math"));
        }
    }

    #[test]
    fn commits_keep_the_original_blob_sha_and_account_attribution() {
        let mut form = EditForm {
            slug: "getting-started".into(),
            content: "# Updated".into(),
            message: "Clarify setup".into(),
            sha: "a".repeat(40),
            confirm: "commit".into(),
        };
        assert!(valid_form(&form));
        let update =
            serde_json::to_value(commit_payload("main", "en", &form, "github-subject")).unwrap();
        assert_eq!(update["sha"], "a".repeat(40));
        assert!(
            update["message"]
                .as_str()
                .unwrap()
                .contains("account github-subject")
        );
        assert_eq!(
            data_encoding::BASE64
                .decode(update["content"].as_str().unwrap().as_bytes())
                .unwrap(),
            b"# Updated"
        );
        form.sha.clear();
        let create =
            serde_json::to_value(commit_payload("main", "en", &form, "github-subject")).unwrap();
        assert!(create.get("sha").is_none());
        form.confirm.clear();
        assert!(!valid_form(&form));
        form.confirm = "commit".into();
        form.content = "x".repeat(MAX_DOCUMENT + 1);
        assert!(!valid_form(&form));
    }

    #[test]
    fn document_commits_require_one_exact_origin() {
        let mut headers = HeaderMap::new();
        assert!(!origin_matches(&headers, "https://hosted.example"));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://hosted.example"),
        );
        assert!(origin_matches(&headers, "https://hosted.example"));
        assert!(!origin_matches(&headers, "https://relay.example"));
        headers.append(
            header::ORIGIN,
            HeaderValue::from_static("https://hosted.example"),
        );
        assert!(!origin_matches(&headers, "https://hosted.example"));
        headers.insert(header::ORIGIN, HeaderValue::from_static("null"));
        assert!(!origin_matches(&headers, "https://hosted.example"));
    }
}
