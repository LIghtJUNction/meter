//! Optional private adapter from Meter's authenticated SSMCP relay frames to Core.
use std::{path::PathBuf, time::Duration};

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    socket: PathBuf,
    pub(crate) token_env: String,
}

pub(crate) struct Wallet {
    client: reqwest::Client,
    credential: String,
}

#[derive(Serialize)]
struct Frame<'a> {
    event_id: &'a str,
    subject: &'a str,
    uploaded: bool,
    bytes: u64,
}

impl Wallet {
    pub(crate) fn open(config: &Config, credential: String) -> crate::Result<Self> {
        if !config.socket.is_absolute() || config.socket.parent().is_none() {
            return Err("LMM wallet socket must be an absolute file path".into());
        }
        let client = crate::http_client::builder()
            .no_proxy()
            .unix_socket(config.socket.as_path())
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_millis(1100))
            .build()?;
        Ok(Self { client, credential })
    }

    pub(crate) async fn reserve(&self, subject: &str, uploaded: bool, bytes: u64) -> StatusCode {
        let Ok(event_id) = crate::random() else {
            return StatusCode::SERVICE_UNAVAILABLE;
        };
        let frame = Frame {
            event_id: &event_id,
            subject,
            uploaded,
            bytes,
        };
        let Ok(payload) = serde_json::to_vec(&frame) else {
            return StatusCode::SERVICE_UNAVAILABLE;
        };
        for _ in 0..2 {
            let response = self
                .client
                .post("http://localhost/internal/ssmcp-relay/v1/reserve")
                .bearer_auth(&self.credential)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(payload.clone())
                .send()
                .await;
            if let Ok(reply) = response {
                return match reply.status() {
                    StatusCode::NO_CONTENT => StatusCode::NO_CONTENT,
                    StatusCode::PAYMENT_REQUIRED => StatusCode::PAYMENT_REQUIRED,
                    StatusCode::FORBIDDEN => StatusCode::FORBIDDEN,
                    status => {
                        eprintln!("SSMCP wallet admission returned HTTP {status}");
                        StatusCode::SERVICE_UNAVAILABLE
                    }
                };
            }
            // Keep the original event when a transport failure hides Core's decision.
        }
        eprintln!("SSMCP wallet admission did not receive a response from Core");
        StatusCode::SERVICE_UNAVAILABLE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, http::HeaderMap, routing::post};
    use serde_json::Value;
    use tokio::net::UnixListener;

    #[tokio::test]
    async fn unix_meter_request_preserves_authenticated_subject_and_wallet_decision() {
        let socket =
            std::env::temp_dir().join(format!("meter-wallet-{}.sock", crate::random().unwrap()));
        let listener = UnixListener::bind(&socket).unwrap();
        let app = Router::new().route(
            "/internal/ssmcp-relay/v1/reserve",
            post(|headers: HeaderMap, Json(frame): Json<Value>| async move {
                assert_eq!(headers["authorization"], "Bearer wallet-test-key");
                assert_eq!(frame["subject"], "823");
                assert!(
                    frame["event_id"]
                        .as_str()
                        .is_some_and(|event| event.len() == 32)
                );
                assert_eq!(frame["uploaded"], true);
                match frame["bytes"].as_u64() {
                    Some(91) => StatusCode::NO_CONTENT,
                    Some(92) => StatusCode::PAYMENT_REQUIRED,
                    _ => StatusCode::BAD_REQUEST,
                }
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let wallet = Wallet::open(
            &Config {
                socket: socket.clone(),
                token_env: "LMM_TEST_UNUSED".into(),
            },
            "wallet-test-key".into(),
        )
        .unwrap();
        assert_eq!(
            wallet.reserve("823", true, 91).await,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            wallet.reserve("823", true, 92).await,
            StatusCode::PAYMENT_REQUIRED
        );
        server.abort();
        let _ = server.await;
        std::fs::remove_file(socket).unwrap();
    }
}
