use axum::{
    http::{HeaderMap, HeaderValue, header},
    response::{IntoResponse, Redirect, Response},
};

pub(crate) const COOKIE: &str = "__Host-meter";

pub(crate) fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut matches = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|entry| entry.trim().split_once('='))
        .filter_map(|(key, value)| (key == name).then_some(value));
    let value = matches.next()?;
    matches.next().is_none().then_some(value)
}

pub(crate) fn session(destination: &str, token: &str, lifetime: &str) -> Response {
    let mut response = Redirect::to(destination).into_response();
    let cookie = format!("{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Lax{lifetime}");
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).expect("valid session cookie"),
    );
    response
}
