//! Public fixtures. Each signed-in account has an independent grant namespace.
//! No account, publisher, native path or process exists behind these entries.

use super::{Operation, Resource};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub(super) const NAMES: [&str; 2] = ["@demo", "@guest"];
const DEVICE: &str = "sandbox";
const ECHO_SCHEMA: &str = r#"{"name":"echo","inputSchema":{"type":"object","properties":{"text":{"type":"string","maxLength":4096}},"required":["text"],"additionalProperties":false}}"#;

#[derive(Clone, Copy)]
enum Node {
    Directory,
    Text(&'static str),
    Echo,
}

const TREE: &[(&str, Node)] = &[
    ("/", Node::Directory),
    ("/bin", Node::Directory),
    ("/bin/echo", Node::Echo),
    ("/docs", Node::Directory),
    (
        "/docs/example.txt",
        Node::Text("This file belongs to the SSMCP test device.\n"),
    ),
    ("/hello.txt", Node::Text("Hello from SSMCP!\n")),
];

fn node(path: &str) -> crate::Result<Node> {
    TREE.iter()
        .find_map(|(key, node)| (*key == path).then_some(*node))
        .ok_or_else(|| "unknown test resource".into())
}

pub(super) fn matches(path: &str) -> bool {
    path.strip_prefix("/_users/")
        .and_then(|tail| tail.split('/').next())
        .is_some_and(|name| NAMES.contains(&name))
}

pub(super) fn subject(name: &str, actor: &str) -> String {
    format!("virtual:{name}:{}", super::hash(actor.as_bytes()))
}

pub(super) fn resource(path: &str, actor: &str) -> crate::Result<Resource> {
    if actor.is_empty() || !matches(path) {
        return Err("unknown test user".into());
    }
    let tail = &path["/_users/".len()..];
    let (name, rest) = tail.split_once('/').unwrap_or((tail, ""));
    let rest = match rest {
        "~sandbox" => "",
        other => other.strip_prefix("~sandbox/").unwrap_or(other),
    };
    let path = format!("/{rest}");
    node(&path)?;
    Ok(Resource {
        owner: subject(name, actor),
        device: DEVICE.into(),
        path,
    })
}

pub(super) fn validate(resource: &Resource, bits: u8) -> crate::Result<()> {
    let virtual_owner = resource
        .owner
        .strip_prefix("virtual:")
        .and_then(|id| id.split_once(':'))
        .is_some_and(|(name, digest)| {
            NAMES.contains(&name)
                && digest.len() == 64
                && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        });
    if !virtual_owner
        || resource.device != DEVICE
        || !matches!(bits, 1 | 4 | 5)
        || (matches!(node(&resource.path)?, Node::Text(_)) && bits == 1)
    {
        return Err("invalid test grant".into());
    }
    Ok(())
}

fn echo(args: &Value) -> crate::Result<Value> {
    let text = args
        .as_object()
        .filter(|object| object.len() == 1)
        .and_then(|object| object.get("text"))
        .and_then(Value::as_str)
        .filter(|text| text.len() <= 4096)
        .ok_or("echo expects only text, up to 4096 bytes")?;
    Ok(json!({"stdout":format!("{text}\n"),"stderr":"","exitCode":0}))
}

fn read(path: &str, text: &str, args: &Value) -> crate::Result<Value> {
    let number = |key: &str, default: u64| match args.get(key) {
        None => Ok(default),
        Some(n) => n.as_u64().ok_or("expected a nonnegative integer"),
    };
    let start = number("offset", 0)?;
    let limit = number("limit", 262144)?;
    let size = text.len() as u64;
    if start > size || !(1..=262144).contains(&limit) {
        return Err("invalid read range".into());
    }
    let end = (start + limit).min(size);
    let bytes = &text.as_bytes()[start as usize..end as usize];
    let mut out =
        json!({"path":path,"offset":start,"next_offset":end,"size":size,"eof":end == size});
    match args.get("encoding").map(Value::as_str) {
        None | Some(Some("utf8" | "utf-8")) => out["text"] = json!(std::str::from_utf8(bytes)?),
        Some(Some("base64")) => out["base64"] = json!(data_encoding::BASE64.encode(bytes)),
        _ => return Err("unknown encoding".into()),
    }
    Ok(out)
}

pub(super) fn fs(
    store: &Grants,
    actor: &str,

    verb: &str,
    path: &str,
    args: &Value,
) -> crate::Result<Value> {
    let target = resource(path, actor)?;
    let kind = node(&target.path)?;
    let allowed = |r: &Resource, op| store.check(actor, r, op);
    // Expose a fixed catalogue for discovery. Modes reflect live ACLs, even
    // when the caller found this file through a saved shell context.
    let metadata = |r: &Resource, node: Node, display: &str| {
        let directory = matches!(node, Node::Directory);
        let read = allowed(
            r,
            if directory {
                Operation::List
            } else {
                Operation::Read
            },
        );
        let execute = match node {
            Node::Directory => allowed(r, Operation::Traverse),
            Node::Echo => allowed(r, Operation::Exec),
            Node::Text(_) => false,
        };
        let mode = 0o400 * u16::from(read) + 0o100 * u16::from(execute);
        json!({"name":display.rsplit('/').next().unwrap_or_default(),"path":display,
            "kind":if directory {"directory"} else {"file"},"mode":format!("{mode:04o}"),
            "requestable":if matches!(node, Node::Text(_)) {"r--"} else {"r-x"}})
    };
    let display = path.trim_end_matches('/');
    match verb {
        "stat" => Ok(metadata(&target, kind, display)),
        "ls" => {
            let mut out = metadata(&target, kind, display);
            let mut entries = Vec::new();
            if matches!(kind, Node::Directory) {
                let prefix = target.path.trim_end_matches('/');
                for &(child, node) in TREE {
                    if let Some((parent, name)) = child.rsplit_once('/')
                        && parent == prefix
                        && !name.is_empty()
                    {
                        let r = Resource {
                            path: child.into(),
                            ..target.clone()
                        };
                        entries.push(metadata(&r, node, &format!("{display}/{name}")));
                    }
                }
            } else {
                entries.push(out.clone());
            }
            out["entries"] = Value::Array(entries);
            Ok(out)
        }
        "cd" | "chroot"
            if matches!(kind, Node::Directory) && allowed(&target, Operation::Traverse) =>
        {
            Ok(metadata(&target, kind, display))
        }
        "read" if allowed(&target, Operation::Read) => match kind {
            Node::Text(text) => read(display, text, args),
            Node::Echo => read(display, ECHO_SCHEMA, args),
            Node::Directory => Err("expected a file".into()),
        },
        "exec" if matches!(kind, Node::Echo) && allowed(&target, Operation::Exec) => echo(args),
        _ => Err("test resource access denied".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_grants_have_one_owner_per_actor_and_fixture() {
        let a = resource("/_users/@demo/hello.txt", "alice").unwrap();
        let alias = resource("/_users/@demo/~sandbox/hello.txt", "alice").unwrap();
        assert_eq!(a, alias);
        assert_ne!(a.owner, subject("@demo", "bob"));
        assert_ne!(a.owner, subject("@guest", "alice"));
        assert!(validate(&a, 4).is_ok());
        assert!(validate(&a, 1).is_err());
        let root = resource("/_users/@demo", "alice").unwrap();
        for bits in 0..=7 {
            assert_eq!(validate(&root, bits).is_ok(), matches!(bits, 1 | 4 | 5));
        }
        for path in [
            "/_users/@demo2",
            "/_users/@demo/~laptop",
            "/_users/@demo/~sandbox/../hello.txt",
            "/_users/@demo//bin/echo",
            "/_users/@demo/_hosts",
            "/_hosts/@guest",
        ] {
            assert!(resource(path, "alice").is_err());
        }
    }

    #[test]
    fn echo_is_literal_bounded_and_only_accepts_text() {
        let result = echo(&json!({"text":"$HOME | cat"})).unwrap();
        assert_eq!(result["stdout"], "$HOME | cat\n");
        assert!(echo(&json!({"text":"x","args":[]})).is_err());
        assert!(echo(&json!({"text":"x".repeat(4097)})).is_err());
    }
}

// Test access is memory-only and cannot change real ACL revisions or unlocks.
#[derive(Clone, Default)]
pub(super) struct Grants {
    entries: BTreeMap<(String, Resource), (u8, u64, bool)>,
}
impl Grants {
    pub(super) fn batch(
        &mut self,
        who: &str,
        items: &[Resource],
        bits: u8,
        until: u64,
    ) -> crate::Result<()> {
        let mut next = self.clone();
        for r in items {
            next.update(who, r, bits, until, false)?;
        }
        *self = next;
        Ok(())
    }
    pub(super) fn update(
        &mut self,
        who: &str,
        r: &Resource,
        bits: u8,
        until: u64,
        read_sample: bool,
    ) -> crate::Result<()> {
        let clock = crate::commerce::now();
        self.entries.retain(|_, v| v.1 > clock);
        let key = (who.to_owned(), r.clone());
        if bits == 0 {
            self.entries.remove(&key).ok_or("no test authorization")?;
        } else {
            if self.entries.len() >= 8192 || until <= clock || until > clock + 1800 {
                return Err("invalid test authorization".into());
            }
            if !r.owner.starts_with("virtual:")
                && self
                    .entries
                    .keys()
                    .filter(|(_, e)| e.owner == r.owner)
                    .count()
                    >= 64
            {
                return Err("test invitation limit reached".into());
            }
            self.entries.insert(key, (bits, until, read_sample));
        }
        Ok(())
    }
    pub(super) fn probe(&self, who: &str, resource: &Resource) -> Option<bool> {
        self.entries
            .get(&(who.to_owned(), resource.clone()))
            .filter(|(bits, expires, _)| {
                *bits == super::store::READ && *expires > crate::commerce::now()
            })
            .map(|entry| entry.2)
    }
    pub(super) fn active(&self) -> impl Iterator<Item = (&str, &Resource, u8, u64)> {
        let now = crate::commerce::now();
        self.entries
            .iter()
            .filter(move |(_, v)| v.1 > now)
            .map(|((account, r), (bits, until, _))| (account.as_str(), r, *bits, *until))
    }
    fn check(&self, actor: &str, r: &Resource, operation: Operation) -> bool {
        let needed = match operation {
            Operation::Read => 4,
            Operation::Exec | Operation::Traverse => 1,
            Operation::List => 5,
            _ => return false,
        };
        self.active().any(|(who, scope, bits, _)| {
            who == actor
                && scope.owner == r.owner
                && scope.device == r.device
                && (scope.path == r.path
                    || bits & 1 != 0
                        && (scope.path == "/"
                            || r.path
                                .strip_prefix(&scope.path)
                                .is_some_and(|tail| tail.starts_with('/'))))
                && bits & needed == needed
        })
    }
}
