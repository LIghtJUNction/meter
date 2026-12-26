//! Loopback-only authorization check for the relay. It is not a command endpoint
//! or an authorization to bypass normal receiver tunnel or billing policy.
use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pair {
    publisher_bearer: String,
    publish_resource: String,
}

fn verify_bearer_subject(app: &App, raw: &str, role: Scope, resource: &str) -> Option<String> {
    let origin = &app.settings.public_url;
    if Scope::for_resource(origin, resource) != Some(role)
        || (role == Scope::Mcp && resource != format!("{origin}/mcp"))
    {
        return None;
    }
    let ("gh-oauth1", claims) = app.receiver.verify(raw)? else {
        return None;
    };
    let mut fields = claims.split('~');
    let (subject, signed_role, audience, nonce) = (
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
    );
    if fields.next().is_some()
        || !crate::commerce::valid_subject(subject)
        || signed_role != role.name()
        || audience != hash(resource)
        || nonce.len() != 32
        || !nonce
            .bytes()
            .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
    {
        return None;
    }
    Some(subject.to_owned())
}

fn grant_for<'a>(
    app: &App,
    all: &'a BTreeMap<String, Grant>,
    raw: &str,
    role: Scope,
    resource: &str,
    now: u64,
) -> Option<&'a Grant> {
    let subject = verify_bearer_subject(app, raw, role, resource)?;
    let origin = &app.settings.public_url;
    let access_hash = hash(raw);
    let issuer = format!("{origin}{}", app.settings.oauth_issuer_path);
    let clients = &app.settings.owner_terminal_consent;
    let current_role_clients = match role {
        Scope::Publish => &clients.publisher_client_hashes,
        Scope::Mcp => &clients.consumer_client_hashes,
    };
    all.values().find(|grant| {
        grant.expires > now
            && !grant.session_id.is_empty()
            && grant.subject == subject
            && grant.scope == role
            && grant.resource == resource
            && current_role_clients.contains(&grant.client)
            && grant.owner_terminal_v1.as_ref().is_some_and(|approval| {
                approval.issuer == issuer
                    && approval.role == role
                    && approval.access_hash.as_deref() == Some(access_hash.as_str())
            })
    })
}

pub(crate) async fn owner_terminal_consent_gate(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    input: std::result::Result<Json<Pair>, axum::extract::rejection::JsonRejection>,
) -> StatusCode {
    if !app.settings.listen.ip().is_loopback() {
        return StatusCode::NOT_FOUND;
    }
    if uri.query().is_some() || headers.contains_key(header::ORIGIN) || !app.verify_meter(&headers)
    {
        return StatusCode::UNAUTHORIZED;
    }
    let Some(consumer) = bearer_value(&headers) else {
        return StatusCode::UNAUTHORIZED;
    };
    let Ok(Json(input)) = input else {
        return StatusCode::BAD_REQUEST;
    };
    let origin = &app.settings.public_url;
    let subject = if app
        .settings
        .owner_terminal_consent
        .allow_authenticated_owner
    {
        let Some(pub_subject) = verify_bearer_subject(
            &app,
            &input.publisher_bearer,
            Scope::Publish,
            &input.publish_resource,
        ) else {
            return StatusCode::FORBIDDEN;
        };
        let Some(con_subject) =
            verify_bearer_subject(&app, consumer, Scope::Mcp, &format!("{origin}/mcp"))
        else {
            return StatusCode::FORBIDDEN;
        };
        if pub_subject != con_subject {
            return StatusCode::FORBIDDEN;
        }
        pub_subject
    } else {
        let Ok(all) = app.protocol.refresh.lock() else {
            return StatusCode::SERVICE_UNAVAILABLE;
        };
        let now = crate::commerce::now();
        let pair = grant_for(
            &app,
            &all,
            &input.publisher_bearer,
            Scope::Publish,
            &input.publish_resource,
            now,
        )
        .zip(grant_for(
            &app,
            &all,
            consumer,
            Scope::Mcp,
            &format!("{origin}/mcp"),
            now,
        ));
        let Some((publisher, consumer)) = pair else {
            return StatusCode::FORBIDDEN;
        };
        if publisher.subject != consumer.subject || publisher.session_id == consumer.session_id {
            return StatusCode::FORBIDDEN;
        }
        publisher.subject.clone()
    };
    let name = input
        .publish_resource
        .rsplit('/')
        .next()
        .expect("verified resource");
    if !app.allowed(&subject)
        || !app
            .directory
            .lock()
            .is_ok_and(|directory| directory.matches_name(&subject, name))
    {
        return StatusCode::FORBIDDEN;
    }
    StatusCode::NO_CONTENT
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Publication {
    publish_resource: String,
}

/// Check just the role of the authenticated publisher before negotiating a
/// terminal offer. Invocation still requires the independent pair check.
pub(crate) async fn owner_terminal_publication_gate(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    input: std::result::Result<Json<Publication>, axum::extract::rejection::JsonRejection>,
) -> StatusCode {
    if !app.settings.listen.ip().is_loopback() {
        return StatusCode::NOT_FOUND;
    }
    if uri.query().is_some() || headers.contains_key(header::ORIGIN) || !app.verify_meter(&headers)
    {
        return StatusCode::UNAUTHORIZED;
    }
    let Some(bearer) = bearer_value(&headers) else {
        return StatusCode::UNAUTHORIZED;
    };
    let Ok(Json(input)) = input else {
        return StatusCode::BAD_REQUEST;
    };
    let (subject, resource) = if app
        .settings
        .owner_terminal_consent
        .allow_authenticated_owner
    {
        let Some(subject) =
            verify_bearer_subject(&app, bearer, Scope::Publish, &input.publish_resource)
        else {
            return StatusCode::FORBIDDEN;
        };
        (subject, input.publish_resource.clone())
    } else {
        let Ok(all) = app.protocol.refresh.lock() else {
            return StatusCode::SERVICE_UNAVAILABLE;
        };
        let Some(grant) = grant_for(
            &app,
            &all,
            bearer,
            Scope::Publish,
            &input.publish_resource,
            crate::commerce::now(),
        ) else {
            return StatusCode::FORBIDDEN;
        };
        (grant.subject.clone(), grant.resource.clone())
    };
    let name = resource.rsplit('/').next().expect("verified resource");
    if !app.allowed(&subject)
        || !app
            .directory
            .lock()
            .is_ok_and(|directory| directory.matches_name(&subject, name))
    {
        return StatusCode::FORBIDDEN;
    }
    StatusCode::NO_CONTENT
}
