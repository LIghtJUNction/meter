// Real HTTP coverage of the GitHub Contents API boundary; included in docs::tests.
use std::{collections::VecDeque, time::Duration};

struct ApiReply {
    status: StatusCode,
    body: String,
    delay: Duration,
}

impl ApiReply {
    fn json(status: StatusCode, body: serde_json::Value) -> Self {
        Self {
            status,
            body: body.to_string(),
            delay: Duration::ZERO,
        }
    }
}

#[derive(Clone)]
struct ApiRequest {
    method: String,
    uri: Uri,
    headers: HeaderMap,
    body: Vec<u8>,
}

struct ApiState {
    replies: tokio::sync::Mutex<VecDeque<ApiReply>>,
    requests: tokio::sync::Mutex<Vec<ApiRequest>>,
}

struct ApiMock {
    repository: Repository,
    state: Arc<ApiState>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for ApiMock {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl ApiMock {
    async fn new(replies: Vec<ApiReply>, timeout: Duration) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin =
            reqwest::Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let state = Arc::new(ApiState {
            replies: tokio::sync::Mutex::new(replies.into()),
            requests: tokio::sync::Mutex::new(Vec::new()),
        });
        let app = Router::new().fallback(api_reply).with_state(state.clone());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            repository: Repository {
                config: config(),
                storage: Storage::GithubRest {
                client: Repository::client_builder()
                    .no_proxy()
                    .timeout(timeout)
                    .connect_timeout(timeout)
                    .build()
                    .unwrap(),
                token: "test-github-token-only".into(),
                test_origin: Some(origin),
                },
                writes: tokio::sync::Mutex::new(()),
            },
            state,
            server,
        }
    }

    async fn requests(&self) -> Vec<ApiRequest> {
        self.state.requests.lock().await.clone()
    }
}

async fn api_reply(
    State(state): State<Arc<ApiState>>,
    request: axum::extract::Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let body = axum::body::to_bytes(body, MAX_DOCUMENT * 2 + 4096)
        .await
        .unwrap();
    state.requests.lock().await.push(ApiRequest {
        method: parts.method.to_string(),
        uri: parts.uri,
        headers: parts.headers,
        body: body.to_vec(),
    });
    let reply = state.replies.lock().await.pop_front().unwrap_or_else(|| {
        ApiReply::json(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({"unexpected": true}),
        )
    });
    if !reply.delay.is_zero() {
        tokio::time::sleep(reply.delay).await;
    }
    (
        reply.status,
        [(header::CONTENT_TYPE, "application/json")],
        reply.body,
    )
        .into_response()
}

fn assert_api_request(request: &ApiRequest, method: &str, path: &str) {
    assert_eq!(request.method, method);
    assert_eq!(request.uri.path(), path);
    assert_eq!(
        request.headers[header::AUTHORIZATION],
        "Bearer test-github-token-only"
    );
    assert_eq!(
        request.headers[header::ACCEPT],
        "application/vnd.github+json"
    );
    assert_eq!(request.headers["x-github-api-version"], "2022-11-28");
    assert_eq!(request.headers[header::USER_AGENT], "SSMCP-documentation");
}

fn api_form() -> EditForm {
    EditForm {
        slug: "start-here".into(),
        content: "# First\n\n正文".into(),
        message: "Create guide".into(),
        sha: String::new(),
        confirm: "commit".into(),
    }
}

#[tokio::test]
async fn contents_api_reads_send_ref_headers_and_decode_content() {
    let markdown = "# Guide\n\nHello, 世界.\n";
    let api = ApiMock::new(
        vec![
            ApiReply::json(
                StatusCode::OK,
                serde_json::json!([
                    {"name": "start-here.md", "type": "file"},
                    {"name": "ignore.txt", "type": "file"},
                    {"name": "nested.md", "type": "dir"}
                ]),
            ),
            ApiReply::json(
                StatusCode::OK,
                serde_json::json!({
                    "type": "file", "encoding": "base64", "size": markdown.len(),
                    "sha": "a".repeat(40),
                    "content": format!("{}\n", data_encoding::BASE64.encode(markdown.as_bytes()))
                }),
            ),
        ],
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(api.repository.list("en").await.unwrap(), ["start-here"]);
    let document = api.repository.document("en", "start-here").await.unwrap();
    assert_eq!(document.markdown, markdown);
    assert_eq!(document.sha, "a".repeat(40));
    let requests = api.requests().await;
    assert_eq!(requests.len(), 2);
    for (request, path) in requests.iter().zip([
        "/repos/example/documentation/contents/public/docs/en",
        "/repos/example/documentation/contents/public/docs/en/start-here.md",
    ]) {
        assert_api_request(request, "GET", path);
        let query =
            form_urlencoded::parse(request.uri.query().unwrap().as_bytes()).collect::<Vec<_>>();
        assert_eq!(query.len(), 1);
        assert_eq!(query[0].0, "ref");
        assert_eq!(query[0].1, "docs/main");
        assert!(request.body.is_empty());
    }
}

#[tokio::test]
async fn contents_api_create_and_edit_preserve_branch_content_and_blob_sha() {
    let api = ApiMock::new(
        vec![
            ApiReply::json(
                StatusCode::CREATED,
                serde_json::json!({"commit": {"sha": "b".repeat(40)}}),
            ),
            ApiReply::json(
                StatusCode::OK,
                serde_json::json!({"commit": {"sha": "c".repeat(40)}}),
            ),
        ],
        Duration::from_secs(2),
    )
    .await;
    let mut form = api_form();
    assert_eq!(
        api.repository
            .save("en", &form, "signed-in-subject")
            .await
            .unwrap(),
        "b".repeat(40)
    );
    let first_content = form.content.clone();
    form.sha = "a".repeat(40);
    form.content = "# Updated\n".into();
    form.message = "Clarify guide".into();
    assert_eq!(
        api.repository
            .save("en", &form, "signed-in-subject")
            .await
            .unwrap(),
        "c".repeat(40)
    );
    let requests = api.requests().await;
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert_api_request(
            request,
            "PUT",
            "/repos/example/documentation/contents/public/docs/en/start-here.md",
        );
        assert_eq!(request.headers[header::CONTENT_TYPE], "application/json");
        assert!(request.uri.query().is_none());
        let payload: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(payload["branch"], "docs/main");
        assert!(
            payload["message"]
                .as_str()
                .unwrap()
                .contains("account signed-in-subject")
        );
    }
    let create: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
    let edit: serde_json::Value = serde_json::from_slice(&requests[1].body).unwrap();
    assert!(create.get("sha").is_none());
    assert_eq!(edit["sha"], "a".repeat(40));
    for (payload, expected) in [
        (&create, first_content.as_bytes()),
        (&edit, form.content.as_bytes()),
    ] {
        assert_eq!(
            data_encoding::BASE64
                .decode(payload["content"].as_str().unwrap().as_bytes())
                .unwrap(),
            expected
        );
    }
    form.content = "x".repeat(MAX_DOCUMENT + 1);
    assert!(matches!(
        api.repository.save("en", &form, "subject").await,
        Err(Failure::Invalid)
    ));
    assert_eq!(
        api.requests().await.len(),
        2,
        "oversized writes must not reach GitHub"
    );
}

#[tokio::test]
async fn contents_api_conflicts_never_replace_the_original_sha_or_retry() {
    let api = ApiMock::new(
        vec![
            ApiReply::json(
                StatusCode::CONFLICT,
                serde_json::json!({"message": "SHA does not match"}),
            ),
            ApiReply::json(
                StatusCode::UNPROCESSABLE_ENTITY,
                serde_json::json!({"message": "File already exists"}),
            ),
        ],
        Duration::from_secs(2),
    )
    .await;
    let mut form = api_form();
    form.sha = "a".repeat(40);
    for _ in 0..2 {
        assert!(matches!(
            api.repository.save("en", &form, "subject").await,
            Err(Failure::Conflict)
        ));
    }
    let requests = api.requests().await;
    assert_eq!(requests.len(), 2);
    for request in requests {
        assert_eq!(request.method, "PUT");
        let payload: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(payload["sha"], "a".repeat(40));
    }
}

#[tokio::test]
async fn contents_api_invalid_responses_and_timeouts_preserve_uncertain_writes() {
    let invalid = || ApiReply {
        status: StatusCode::OK,
        body: "not json".into(),
        delay: Duration::ZERO,
    };
    let mut delayed = ApiReply::json(
        StatusCode::OK,
        serde_json::json!({"commit": {"sha": "d".repeat(40)}}),
    );
    delayed.delay = Duration::from_secs(1);
    let api = ApiMock::new(
        vec![
            invalid(),
            invalid(),
            ApiReply::json(
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({"message": "temporarily unavailable"}),
            ),
            delayed,
        ],
        Duration::from_millis(250),
    )
    .await;
    assert!(matches!(
        api.repository.document("en", "start-here").await,
        Err(Failure::Unavailable)
    ));
    for _ in 0..3 {
        assert!(matches!(
            api.repository.save("en", &api_form(), "subject").await,
            Err(Failure::Uncertain)
        ));
    }
    let requests = api.requests().await;
    assert_eq!(
        requests.len(),
        4,
        "an ambiguous write must never be retried automatically"
    );
    assert_eq!(requests[0].method, "GET");
    assert!(requests[1..].iter().all(|request| request.method == "PUT"));
}
