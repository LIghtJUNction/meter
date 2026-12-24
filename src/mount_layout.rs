//! Presentation paths for the opt-in Linux-style virtual mount browser.
//!
//! This module deliberately does not resolve identities, authorize operations, or
//! provide a native filesystem path. The eventual browser adapter must pass
//! each Canonical path through the existing authenticated resource loader and
//! keep the existing permission checks and action links. Public virtual nodes
//! are typed separately so an unimplemented node can never fall back to a
//! publisher's ordinary filesystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Layout {
    Legacy,
    Fhs,
}

impl Layout {
    /// A new bare mount-browser visit uses the virtual view. Old bookmarked URLs
    /// carrying a path keep their original semantics unless layout is explicit.
    pub(super) fn select(layout: Option<&str>, has_path: bool) -> Result<Self, PathError> {
        match layout {
            Some("legacy") => Ok(Self::Legacy),
            Some("fhs") => Ok(Self::Fhs),
            None if has_path => Ok(Self::Legacy),
            None => Ok(Self::Fhs),
            Some(_) => Err(PathError::Invalid),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum PathError {
    Invalid,
    NotFound,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum PublicNode {
    Home,
    Etc,
    Announcement,
    Usr,
    Tools,
    /// The public dispatcher must verify the name against its reviewed registry.
    Tool(String),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Destination {
    /// Render a synthetic directory; do not issue an MCP ls /.
    Root,
    ServiceCatalog,
    /// Existing, authority-bearing protocol path. This is not authorization.
    Canonical(String),
    /// Account home; the existing catalog only checks access, not personal mount identity.
    PersonalHome(String),
    /// Explicit old bookmark; never enumerate as an account-home child.
    LegacyDeviceAlias(String),
    /// Requires the verified reserved public principal and explicit dispatcher.
    /// Never treat its display spelling as a device path.
    Public(PublicNode),
}

const LIMIT: usize = 4096;

fn segment(part: &str) -> bool {
    !matches!(part, "" | "." | "..")
        && !part
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | ':'))
}

fn username(part: &str) -> bool {
    matches!(part, "@demo" | "@guest")
        || (!part.is_empty()
            && part.len() <= 64
            && part.as_bytes()[0].is_ascii_alphabetic()
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b)))
}

fn device(part: &str) -> bool {
    part.len() <= 64
        && part
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && segment(part)
}

fn peer(part: &str) -> bool {
    part.len() <= 260
        && !part.contains('@')
        && !part
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\'))
        && part
            .parse::<axum::http::uri::Authority>()
            .is_ok_and(|authority| authority.as_str() == part && !authority.host().is_empty())
}

fn join(prefix: &str, parts: &[&str]) -> Result<String, PathError> {
    let path = if parts.is_empty() {
        prefix.to_owned()
    } else {
        format!("{prefix}/{}", parts.join("/"))
    };
    if path.len() > LIMIT {
        return Err(PathError::Invalid);
    }
    Ok(path)
}

/// Parse only an explicitly selected virtual view, after the HTTP query is
/// decoded once. Percent characters are literal resource-name data (as in the
/// canonical shell), not a second URI-encoding layer. Reject ambiguous and
/// traversal segments rather than normalizing them into another namespace.
pub(super) fn resolve(path: &str) -> Result<Destination, PathError> {
    if path == "/" {
        return Ok(Destination::Root);
    }
    if path.len() > LIMIT || !path.starts_with('/') {
        return Err(PathError::Invalid);
    }
    let parts: Vec<_> = path[1..].split('/').collect();
    if parts.iter().enumerate().any(|(i, part)| {
        if i == 2 && parts.get(..2) == Some(&["srv", "shared"]) {
            !peer(part)
        } else {
            !segment(part)
        }
    }) {
        return Err(PathError::Invalid);
    }
    let canonical = |prefix: &str, rest: &[&str]| join(prefix, rest).map(Destination::Canonical);
    match parts.as_slice() {
        ["home"] => canonical("/_users", &[]),
        ["home", "public"] => Ok(Destination::Public(PublicNode::Home)),
        ["home", "public", "announcement"] => Ok(Destination::Public(PublicNode::Announcement)),
        ["home", "public", "tools"] => Ok(Destination::Public(PublicNode::Tools)),
        ["home", "public", "tools", name] if device(name) => {
            Ok(Destination::Public(PublicNode::Tool((*name).to_owned())))
        }
        ["home", "public", ..] => Err(PathError::NotFound),
        ["home", "me"] => canonical("/_users/me", &[]),
        ["home", owner] if username(owner) => {
            join(&format!("/_users/{owner}"), &[]).map(Destination::PersonalHome)
        }
        ["home", owner, host, rest @ ..] if username(owner) && device(host) => {
            join(&format!("/_users/{owner}/~{host}"), rest).map(Destination::LegacyDeviceAlias)
        }
        ["mnt"] => canonical("/_hosts", &[]),
        ["mnt", host, rest @ ..] if device(host) => canonical(&format!("/_hosts/{host}"), rest),
        ["srv"] => Ok(Destination::ServiceCatalog),
        ["srv", "groups", rest @ ..] => canonical("/_teams", rest),
        ["srv", "shared", rest @ ..] => canonical("/_shared", rest),
        ["etc"] => Ok(Destination::Public(PublicNode::Etc)),
        ["etc", "announcement"] => Ok(Destination::Public(PublicNode::Announcement)),
        ["usr"] => Ok(Destination::Public(PublicNode::Usr)),
        ["usr", "bin"] => Ok(Destination::Public(PublicNode::Tools)),
        ["usr", "bin", name] if device(name) => {
            Ok(Destination::Public(PublicNode::Tool((*name).to_owned())))
        }
        _ => Err(PathError::NotFound),
    }
}

/// Project a canonical path to its display spelling only when the round trip
/// preserves its exact identity. In particular, implicit-primary user paths,
/// legacy external owner@peer user paths, and admin paths stay canonical.
pub(super) fn display(canonical: &str) -> Option<String> {
    let raw = canonical.strip_prefix('/')?;
    let parts: Vec<_> = raw.split('/').collect();
    let path = match parts.as_slice() {
        ["_users", "public", ..] => return None,
        ["_users"] => "/home".into(),
        ["_users", owner] if username(owner) => format!("/home/{owner}"),
        ["_users", owner, host, rest @ ..] if username(owner) => {
            let host = host.strip_prefix('~')?;
            if !device(host) {
                return None;
            }
            join(&format!("/home/{owner}/{host}"), rest).ok()?
        }
        ["_hosts", rest @ ..] => join("/mnt", rest).ok()?,
        ["_teams", rest @ ..] => join("/srv/groups", rest).ok()?,
        ["_shared", rest @ ..] => join("/srv/shared", rest).ok()?,
        _ => return None,
    };
    matches!(resolve(&path), Ok(Destination::Canonical(ref result) | Destination::PersonalHome(ref result) | Destination::LegacyDeviceAlias(ref result)) if result == canonical)
        .then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layouts_never_reinterpret_bookmarks() {
        assert_eq!(Layout::select(None, false), Ok(Layout::Fhs));
        assert_eq!(Layout::select(None, true), Ok(Layout::Legacy));
        assert_eq!(Layout::select(Some("legacy"), false), Ok(Layout::Legacy));
        assert_eq!(Layout::select(Some("fhs"), true), Ok(Layout::Fhs));
        assert_eq!(
            Layout::select(Some("unknown"), true),
            Err(PathError::Invalid)
        );
    }

    #[test]
    fn virtual_root_and_catalogs_are_distinct() {
        assert_eq!(resolve("/"), Ok(Destination::Root));
        assert_eq!(resolve("/srv"), Ok(Destination::ServiceCatalog));
        for (fhs, canonical) in [
            ("/home", "/_users"),
            ("/home/alice", "/_users/alice"),
            ("/home/alice/phone", "/_users/alice/~phone"),
            ("/home/bob/phone/home/x", "/_users/bob/~phone/home/x"),
            ("/mnt", "/_hosts"),
            ("/mnt/phone/home/x", "/_hosts/phone/home/x"),
            ("/srv/groups", "/_teams"),
            ("/srv/groups/studio/a", "/_teams/studio/a"),
            ("/srv/shared", "/_shared"),
            (
                "/srv/shared/peer.test:8443/share/x",
                "/_shared/peer.test:8443/share/x",
            ),
            (
                "/home/@demo/sandbox/docs/example.txt",
                "/_users/@demo/~sandbox/docs/example.txt",
            ),
        ] {
            assert_eq!(
                resolve(fhs),
                Ok(if fhs.starts_with("/home/") {
                    if fhs.matches('/').count() == 2 {
                        Destination::PersonalHome(canonical.to_owned())
                    } else {
                        Destination::LegacyDeviceAlias(canonical.to_owned())
                    }
                } else {
                    Destination::Canonical(canonical.to_owned())
                }),
                "{fhs}"
            );
            assert_eq!(display(canonical).as_deref(), Some(fhs), "{canonical}");
        }
    }

    #[test]
    fn no_implicit_primary_ambiguity_or_scope_change() {
        assert_eq!(display("/_users/alice/phone"), None);
        assert_eq!(
            display("/_users/alice/~phone"),
            Some("/home/alice/phone".into())
        );
        assert_eq!(display("/home/alice/phone"), None);
        assert_eq!(display("/_users/alice@peer.test/~phone"), None);
        assert_eq!(display("/_admin"), None);
        assert_eq!(resolve("/_admin"), Err(PathError::NotFound));
        for path in [
            "/etc/passwd",
            "/usr/bin/tool/secret",
            "/proc",
            "/sys",
            "/dev",
            "/root",
            "/var",
        ] {
            assert_eq!(resolve(path), Err(PathError::NotFound), "{path}");
        }
    }

    #[test]
    fn public_nodes_require_separate_reserved_dispatch() {
        for (path, node) in [
            ("/home/public", PublicNode::Home),
            ("/etc", PublicNode::Etc),
            ("/etc/announcement", PublicNode::Announcement),
            ("/home/public/announcement", PublicNode::Announcement),
            ("/usr", PublicNode::Usr),
            ("/usr/bin", PublicNode::Tools),
            ("/home/public/tools", PublicNode::Tools),
            ("/usr/bin/health", PublicNode::Tool("health".into())),
        ] {
            assert_eq!(resolve(path), Ok(Destination::Public(node)), "{path}");
        }
        assert_eq!(display("/_users/public/announcement"), None);
        assert_eq!(resolve("/home/public/phone"), Err(PathError::NotFound));
        assert_eq!(resolve("/home/Public/phone"), Err(PathError::NotFound));
    }

    #[test]
    fn rejects_traversal_and_ambiguous_spelling() {
        for path in [
            "home/alice",
            "//home",
            "/home/",
            "/home/../mnt",
            "/home/alice/./phone",
            "/mnt/phone//home",
            "/mnt/phone/../other",
            "/mnt/phone/x\\y",
            "/mnt/phone/x\u{0000}",
            "/etc/announcement/..",
            "/srv/shared/a@b/share",
            "/srv/shared/peer.test:8443/../x",
        ] {
            assert_eq!(resolve(path), Err(PathError::Invalid), "{path:?}");
        }
        for path in [
            "/home/alice/~phone",
            "/mnt/~phone",
            "/home/alice@peer/phone",
        ] {
            assert_eq!(resolve(path), Err(PathError::NotFound), "{path}");
        }
        assert_eq!(
            resolve("/mnt/phone/files/a%2Fb"),
            Ok(Destination::Canonical("/_hosts/phone/files/a%2Fb".into()))
        );
        assert_eq!(
            resolve(&format!("/mnt/phone/{}", "x".repeat(LIMIT))),
            Err(PathError::Invalid)
        );
        // Canonical qualification must respect the same limit.
        assert_eq!(
            resolve(&format!("/home/alice/phone/{}", "x".repeat(4078))),
            Err(PathError::Invalid)
        );
    }
}
