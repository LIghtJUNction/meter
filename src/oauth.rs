use axum::{
    body::{Body, to_bytes},
    extract::Request,
    http::{HeaderValue, Method, StatusCode, Uri, header},
    response::{IntoResponse, Redirect, Response},
};
use data_encoding::BASE64URL_NOPAD;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, de::DeserializeOwned};
use std::{collections::BTreeSet, env, sync::Arc, time::Duration};
use tokio::time::timeout;

use super::{IO_TIMEOUT, auth::Credentials, portal};
use crate::Result;

const DEFAULT_LOGIN_PATH: &str = "/oauth/github";
const STATE_PREFIX: &str = "meter-";

fn default_login_path() -> String {
    DEFAULT_LOGIN_PATH.into()
}

fn github_oauth_path(path: &str) -> bool {
    let Some(tail) = ["/oauth/", "/ssmcp/oauth/", "/api/oauth/"]
        .into_iter()
        .find_map(|prefix| path.strip_prefix(prefix))
    else {
        return false;
    };
    path.len() <= 255
        && !matches!(
            path,
            "/oauth/authorize"
                | "/oauth/consent"
                | "/oauth/register"
                | "/oauth/token"
                | "/oauth/device"
                | "/oauth/device/code"
                | "/ssmcp/oauth/device"
                | "/ssmcp/oauth/device/code"
        )
        && tail.split('/').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        })
}

const AUTHORIZE_URL: &str = "https://github.com/login/oauth/authorize";
const TOKEN_URL: &str = "https://github.com/login/oauth/access_token";
const PROFILE_URL: &str = "https://api.github.com/user";
const COOKIE: &str = "__Host-meter-github";
const FLOW_KIND: &str = "gh-flow1";
const FLOW_LIFETIME: Duration = Duration::from_secs(600);

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OAuthConfig {
    github: GithubConfig,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct GithubConfig {
    client_id: String,
    client_secret_env: String,
    redirect_uri: String,
    #[serde(default = "default_login_path")]
    login_path: String,
    #[serde(default)]
    allowed_user_ids: Option<BTreeSet<u64>>,
}

pub(super) struct Github {
    client: Client<HttpsConnector<HttpConnector>, Body>,
    client_id: String,
    client_secret: String,
    redirect_uri: String,
    authority: String,
    login_path: String,
    callback_path: String,
    allowed_user_ids: Option<BTreeSet<u64>>,
}

#[derive(Clone, Deserialize)]
struct Callback {
    code: String,
    state: String,
}

#[derive(Clone, Deserialize)]
struct AccessToken {
    access_token: String,
}

#[derive(Clone, Deserialize)]
struct GithubUser {
    id: u64,
}

impl Github {
    pub(super) fn unrestricted_registration(&self) -> bool {
        self.allowed_user_ids.is_none()
    }

    pub(super) fn allows_passkey_subject(&self, id: u64) -> bool {
        self.allowed_user_ids
            .as_ref()
            .is_none_or(|ids| ids.contains(&id))
    }

    pub(super) fn new(config: OAuthConfig, public_origin: &str) -> Result<Self> {
        let config = config.github;
        let redirect_uri = config.redirect_uri;
        let uri: Uri = redirect_uri.parse()?;
        let authority = uri
            .authority()
            .filter(|authority| !authority.as_str().contains('@'))
            .ok_or("GitHub OAuth redirect_uri needs a hostname")?;
        let callback_path = uri.path().to_owned();
        if uri.scheme_str() != Some("https")
            || uri.query().is_some()
            || redirect_uri.contains('#')
            || redirect_uri != format!("{public_origin}{callback_path}")
            || !github_oauth_path(&callback_path)
        {
            return Err(
                "GitHub OAuth redirect_uri must be a literal OAuth path on public_url".into(),
            );
        }
        if !github_oauth_path(&config.login_path) || config.login_path == callback_path {
            return Err("GitHub OAuth login_path must be a distinct literal OAuth path".into());
        }
        if config.client_id.is_empty()
            || config.client_id.len() > 256
            || !config
                .client_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        {
            return Err("invalid GitHub OAuth client_id".into());
        }
        let client_secret = env::var(&config.client_secret_env).map_err(|_| {
            format!(
                "set the GitHub OAuth client secret in {}",
                config.client_secret_env
            )
        })?;
        if client_secret.is_empty()
            || client_secret.len() > 1024
            || !client_secret.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err("invalid GitHub OAuth client secret".into());
        }
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls_config()?)
            .https_only()
            .enable_http1()
            .build();
        Ok(Self {
            client: Client::builder(TokioExecutor::new()).build(connector),
            client_id: config.client_id,
            client_secret,
            redirect_uri,
            authority: authority.to_string(),
            login_path: config.login_path,
            callback_path,
            allowed_user_ids: config.allowed_user_ids,
        })
    }

    pub(super) fn login_path(&self) -> &str {
        &self.login_path
    }

    pub(super) fn callback_path(&self) -> &str {
        &self.callback_path
    }

    pub(super) async fn route(&self, credentials: &Credentials, request: Request) -> Response {
        let mut hosts = request.headers().get_all(header::HOST).iter();
        if hosts
            .next()
            .and_then(|host| host.to_str().ok())
            .is_none_or(|host| !host.eq_ignore_ascii_case(&self.authority))
            || hosts.next().is_some()
        {
            return StatusCode::MISDIRECTED_REQUEST.into_response();
        }
        if request.method() != Method::GET {
            return (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "GET")]).into_response();
        }

        if request.uri().path() == self.login_path() {
            return self.start(credentials).unwrap_or_else(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Could not start GitHub sign-in.",
                )
                    .into_response()
            });
        }

        if request.uri().path() != self.callback_path() {
            return StatusCode::NOT_FOUND.into_response();
        }
        self.finish(
            credentials,
            callback(credentials, &request),
            [TOKEN_URL, PROFILE_URL],
        )
        .await
    }

    async fn finish(
        &self,
        credentials: &Credentials,
        authorization: Option<(String, String)>,
        endpoints: [&str; 2],
    ) -> Response {
        let Some((code, verifier)) = authorization else {
            return (
                StatusCode::BAD_REQUEST,
                "GitHub sign-in is invalid or expired. Start again from the homepage.",
            )
                .into_response();
        };
        let reply = match timeout(IO_TIMEOUT, self.profile(&code, &verifier, endpoints)).await {
            Ok(Ok(user))
                if self
                    .allowed_user_ids
                    .as_ref()
                    .is_some_and(|ids| !ids.contains(&user.id)) =>
            {
                (
                    StatusCode::FORBIDDEN,
                    "This GitHub account is not allowed to sign in.",
                )
                    .into_response()
            }
            Ok(Ok(user)) => credentials
                .issue_github_session(user.id)
                .map(|token| portal::session("/account", &token, ""))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
            _ => (
                StatusCode::BAD_GATEWAY,
                "GitHub sign-in could not be verified.",
            )
                .into_response(),
        };
        with_flow_cookie(reply, "", 0)
    }

    fn start(&self, credentials: &Credentials) -> Result<Response> {
        let mut random = [0; 64];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| "cannot generate OAuth state")?;
        // Dispatch only. GitHub callbacks still require the exact signed cookie and PKCE.
        let state = format!("{STATE_PREFIX}{}", BASE64URL_NOPAD.encode(&random[..32]));
        let verifier = BASE64URL_NOPAD.encode(&random[32..]);
        let challenge = BASE64URL_NOPAD.encode(digest(&SHA256, verifier.as_bytes()).as_ref());
        let query = encode(&[
            ("client_id", &self.client_id),
            ("redirect_uri", &self.redirect_uri),
            ("state", &state),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]);
        let cookie = credentials.sign(FLOW_KIND, &format!("{state}.{verifier}"), FLOW_LIFETIME)?;
        Ok(with_flow_cookie(
            Redirect::to(&format!("{AUTHORIZE_URL}?{query}")).into_response(),
            &cookie,
            FLOW_LIFETIME.as_secs(),
        ))
    }

    async fn profile(
        &self,
        code: &str,
        verifier: &str,
        [token_url, profile_url]: [&str; 2],
    ) -> Result<GithubUser> {
        let fields = encode(&[
            ("client_id", &self.client_id),
            ("client_secret", &self.client_secret),
            ("redirect_uri", &self.redirect_uri),
            ("code", code),
            ("code_verifier", verifier),
        ]);
        let token: AccessToken = self
            .json(
                Request::post(token_url)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(fields))?,
            )
            .await?;
        let user: GithubUser = self
            .json(
                Request::get(profile_url)
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", token.access_token),
                    )
                    .body(Body::empty())?,
            )
            .await?;
        if user.id == 0 {
            return Err("invalid GitHub user identifier".into());
        }
        Ok(user)
    }

    async fn json<T: DeserializeOwned>(&self, mut request: Request) -> Result<T> {
        request
            .headers_mut()
            .insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        request
            .headers_mut()
            .insert(header::USER_AGENT, HeaderValue::from_static("meter"));
        let response = self.client.request(request).await?;
        if !response.status().is_success() {
            return Err("GitHub rejected the OAuth request".into());
        }
        let bytes = to_bytes(Body::new(response.into_body()), 128 * 1024).await?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

fn tls_config() -> Result<ClientConfig> {
    Ok(
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(RootCertStore::from_iter(
                webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
            ))
            .with_no_client_auth(),
    )
}

fn callback(credentials: &Credentials, request: &Request) -> Option<(String, String)> {
    let query = request.uri().query().filter(|query| query.len() <= 2048)?;
    let Callback { code, state } = serde_urlencoded::from_str(query).ok()?;
    let (FLOW_KIND, flow) = credentials.verify(portal::cookie(request.headers(), COOKIE)?)? else {
        return None;
    };
    let (expected, verifier) = flow.split_once('.')?;
    (state == expected && !code.is_empty()).then(|| (code, verifier.to_owned()))
}

fn encode(fields: &[(&str, &str)]) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish()
}

fn with_flow_cookie(mut reply: Response, token: &str, max_age: u64) -> Response {
    let value =
        format!("{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={max_age}");
    reply.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&value).expect("valid OAuth cookie"),
    );
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::{server::conn::http1, service::service_fn};
    use hyper_util::rt::TokioIo;
    use std::{collections::BTreeMap, convert::Infallible};
    use tokio::net::TcpListener;

    #[test]
    fn configurable_github_routes_are_literal_and_do_not_overlap_mcp_oauth() {
        for path in [
            "/oauth/github",
            "/oauth/callback/github",
            "/ssmcp/oauth/github",
        ] {
            assert!(github_oauth_path(path), "{path}");
        }
        for path in [
            "/healthz",
            "/account/settings",
            "/oauth/authorize",
            "/oauth/token",
            "/oauth/github?next=foo",
            "/oauth/github#fragment",
            "/oauth/{provider}",
            "/oauth/a/../b",
            "/oauth/%2e%2e/github",
            "/oauth/github/",
            "/oauth//github",
        ] {
            assert!(!github_oauth_path(path), "{path}");
        }
    }

    #[tokio::test]
    async fn oauth_callback_checks_state_and_uses_verified_github_identity() {
        let credentials = Credentials::new(b"test-server-key");
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls_config().unwrap())
            .https_or_http()
            .enable_http1()
            .build();
        let github = Github {
            client: Client::builder(TokioExecutor::new()).build(connector),
            client_id: "test-client-id".into(),
            client_secret: "test-client-secret".into(),
            redirect_uri: "https://relay.example/oauth/github".into(),
            authority: "relay.example".into(),
            login_path: "/ssmcp/oauth/github".into(),
            callback_path: "/oauth/github".into(),
            allowed_user_ids: Some(BTreeSet::from([123])),
        };

        let start = github.start(&credentials).unwrap();
        let location = start.headers()[header::LOCATION].to_str().unwrap();
        let query: BTreeMap<String, String> =
            serde_urlencoded::from_str(location.split_once('?').unwrap().1).unwrap();
        assert_eq!(query["code_challenge_method"], "S256");
        assert_eq!(query["redirect_uri"], github.redirect_uri);
        let state = query["state"].strip_prefix(STATE_PREFIX).unwrap();
        assert_eq!(BASE64URL_NOPAD.decode(state.as_bytes()).unwrap().len(), 32);
        assert!(!location.contains("test-client-secret"));
        let cookie = start.headers()[header::SET_COOKIE].to_str().unwrap();
        assert!(cookie.contains("Secure; HttpOnly; SameSite=Lax"));
        let cookie = cookie.split(';').next().unwrap();

        let authorization = |state: &str, cookie: &str| {
            let request = Request::get(format!(
                "{}?state={state}&code=github-code",
                github.callback_path()
            ))
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .unwrap();
            callback(&credentials, &request)
        };
        let dummy = ["http://127.0.0.1:1"; 2];
        assert_eq!(
            github
                .finish(&credentials, authorization("wrong", cookie), dummy)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            github
                .finish(&credentials, authorization(&query["state"], ""), dummy)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );

        let challenge = query["code_challenge"].clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authority = listener.local_addr().unwrap();
        let provider = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let challenge = challenge.clone();
                tokio::spawn(async move {
                    let service = service_fn(|request: hyper::Request<hyper::body::Incoming>| {
                        let challenge = challenge.clone();
                        async move {
                            let reply = match request.uri().path() {
                                "/login/oauth/access_token" => {
                                    assert_eq!(request.method(), Method::POST);
                                    let bytes = to_bytes(Body::new(request.into_body()), 4096)
                                        .await
                                        .unwrap();
                                    let form: BTreeMap<String, String> =
                                        serde_urlencoded::from_bytes(&bytes).unwrap();
                                    assert_eq!(form["client_id"], "test-client-id");
                                    assert_eq!(form["client_secret"], "test-client-secret");
                                    assert_eq!(form["code"], "github-code");
                                    assert_eq!(
                                        form["redirect_uri"],
                                        "https://relay.example/oauth/github"
                                    );
                                    assert_eq!(
                                        BASE64URL_NOPAD.encode(
                                            digest(&SHA256, form["code_verifier"].as_bytes())
                                                .as_ref()
                                        ),
                                        challenge
                                    );
                                    r#"{"access_token":"github-access-token"}"#
                                }
                                "/user" => {
                                    assert_eq!(request.method(), Method::GET);
                                    assert_eq!(
                                        request.headers()[header::AUTHORIZATION],
                                        "Bearer github-access-token"
                                    );
                                    r#"{"id":123,"login":"can-be-renamed"}"#
                                }
                                _ => panic!("unexpected provider request"),
                            };
                            Ok::<_, Infallible>(Response::new(Body::from(reply)))
                        }
                    });
                    http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await
                        .unwrap();
                });
            }
        });
        let token_url = format!("http://{authority}/login/oauth/access_token");
        let user_url = format!("http://{authority}/user");
        let code = || authorization(&query["state"], cookie);
        let reply = github
            .finish(&credentials, code(), [&token_url, &user_url])
            .await;
        assert_eq!(reply.status(), StatusCode::SEE_OTHER);
        assert_eq!(reply.headers()[header::LOCATION], "/account");
        let session = reply.headers()[header::SET_COOKIE].to_str().unwrap();
        let session = session
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap()
            .1;
        assert_eq!(
            credentials.github_session(session).unwrap().name(),
            "github-123"
        );

        provider.abort();
    }
}
