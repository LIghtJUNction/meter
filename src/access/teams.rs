//! Team paths live entirely in the receiver. Only the private state file has a host path.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::PathBuf,
};

use crate::Result;

const ROOT: &str = "/_teams";
const CHAT: &str = "chat.log";
const MAX_STATE: usize = 16 * 1024 * 1024;
const MAX_TEAMS: usize = 256;
const MAX_OWNED: usize = 8;
const MAX_MEMBERS: usize = 64;
const MAX_NODES: usize = 256;
const MAX_FILE: usize = 256 * 1024;
const MAX_TEAM: usize = 1024 * 1024;

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Role {
    Reader,
    Writer,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Team {
    owner: String,
    members: BTreeMap<String, Role>,
    // Relative canonical paths. A directory is null and an empty file is "".
    nodes: BTreeMap<String, Option<String>>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    schema: u8,
    revision: u64,
    teams: BTreeMap<String, Team>,
}

pub(super) struct Teams {
    directory: File,
    state: State,
    failed: bool,
}

fn valid_subject(subject: &str) -> bool {
    !subject.is_empty() && subject.len() <= 512 && !subject.chars().any(char::is_control)
}

pub(super) fn valid_name(name: &str) -> bool {
    name.len() <= 64
        && name.chars().next().is_some_and(char::is_alphanumeric)
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
}

fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 512
        && path.split('/').count() <= 16
        && path.split('/').all(|part| {
            part.len() <= 128
                && !matches!(part, "" | "." | "..")
                && !part.contains(['\\', ':'])
                && !part.chars().any(char::is_control)
        })
}

impl Team {
    fn writable(&self, actor: &str) -> Option<bool> {
        if self.owner == actor {
            Some(true)
        } else {
            self.members
                .get(actor)
                .map(|role| matches!(role, Role::Writer))
        }
    }

    fn parent_exists(&self, path: &str) -> bool {
        path.rsplit_once('/')
            .is_none_or(|(dir, _)| matches!(self.nodes.get(dir), Some(None)))
    }

    fn valid(&self) -> bool {
        valid_subject(&self.owner)
            && self.members.len() <= MAX_MEMBERS
            && !self.members.contains_key(&self.owner)
            && self.members.keys().all(|id| valid_subject(id))
            && self.nodes.len() <= MAX_NODES
            && matches!(self.nodes.get(CHAT), Some(Some(_)))
            && self.nodes.iter().all(|(path, content)| {
                valid_path(path)
                    && self.parent_exists(path)
                    && content.as_ref().is_none_or(|s| s.len() <= MAX_FILE)
            })
            && self
                .nodes
                .values()
                .flatten()
                .map(String::len)
                .sum::<usize>()
                <= MAX_TEAM
    }

    fn change_file(&mut self, verb: &str, path: &str, author: &str, args: &Value) -> Result<usize> {
        if !valid_path(path) || !self.parent_exists(path) {
            return Err("invalid team path or missing parent".into());
        }
        if !args.is_null()
            && !args.as_object().is_some_and(|obj| {
                obj.keys()
                    .all(|key| key == "path" || (verb != "mkdir" && key == "text"))
            })
        {
            return Err("team files accept UTF-8 text only".into());
        }
        let text = if verb == "mkdir" {
            ""
        } else {
            args["text"]
                .as_str()
                .filter(|s| s.len() <= MAX_FILE)
                .ok_or("invalid team file text")?
        };
        if matches!(verb, "create" | "mkdir") {
            if self.nodes.len() >= MAX_NODES || self.nodes.contains_key(path) {
                return Err("team entry exists or limit reached".into());
            }
            self.nodes
                .insert(path.into(), (verb == "create").then(|| text.to_owned()));
            return Ok(text.len());
        }
        let file = self
            .nodes
            .get_mut(path)
            .and_then(Option::as_mut)
            .ok_or("team file unavailable")?;
        if path == CHAT {
            if verb != "append" || text.trim().is_empty() || text.len() > 4096 {
                return Err("chat.log only accepts nonempty messages up to 4096 bytes".into());
            }
            let record = json!({"at":crate::commerce::now(),"from":author,"text":text});
            let line = format!("{record}\n");
            file.push_str(&line);
            Ok(line.len())
        } else {
            if verb == "write" {
                file.clear();
            }
            file.push_str(text);
            Ok(text.len())
        }
    }
}

fn metadata(path: &str, content: Option<&str>, writable: bool) -> Value {
    let (kind, mode) = match (content.is_some(), writable) {
        (false, false) => ("directory", "0500"),
        (false, true) => ("directory", "0700"),
        (true, false) => ("file", "0400"),
        (true, true) => ("file", "0600"),
    };
    let mut node = json!({"path":path,"name":path.rsplit('/').next(),"kind":kind,"mode":mode});
    if let Some(file) = content {
        node["size"] = json!(file.len());
        if path.split('/').count() == 4 && path.ends_with("/chat.log") {
            node["append_only"] = json!(true);
        }
    }
    node
}

fn read_text(mut node: Value, file: &str, args: &Value) -> Result<Value> {
    if args
        .get("encoding")
        .is_some_and(|e| e != "utf8" && e != "utf-8")
    {
        return Err("team files are UTF-8 text".into());
    }
    let integer = |key: &str, default: usize| match args.get(key) {
        None => Some(default),
        Some(value) => value.as_u64().and_then(|n| usize::try_from(n).ok()),
    };
    let offset = integer("offset", 0)
        .filter(|n| file.is_char_boundary(*n))
        .ok_or("invalid offset")?;
    let limit = integer("limit", MAX_FILE)
        .filter(|n| (1..=MAX_FILE).contains(n))
        .ok_or("invalid limit")?;
    let end = file.floor_char_boundary((offset + limit).min(file.len()));
    if end == offset && offset != file.len() {
        return Err("limit cannot fit the next character".into());
    }
    node["text"] = json!(&file[offset..end]);
    node["offset"] = json!(offset);
    node["next_offset"] = json!(end);
    node["eof"] = json!(end == file.len());
    Ok(node)
}

fn location(directory: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()))
}

impl Teams {
    pub(super) fn open(directory: &File) -> Result<Self> {
        let state = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(location(directory).join("teams.json"))
        {
            Err(error) if error.kind() == ErrorKind::NotFound => State {
                schema: 1,
                revision: 0,
                teams: BTreeMap::new(),
            },
            Err(error) => return Err(error.into()),
            Ok(file) => {
                let meta = file.metadata()?;
                if !meta.is_file()
                    || meta.nlink() != 1
                    || meta.uid() != directory.metadata()?.uid()
                    || meta.mode() & 0o7077 != 0
                    || meta.len() > MAX_STATE as u64
                {
                    return Err("invalid team file permissions or size".into());
                }
                let mut bytes = Vec::new();
                file.take(MAX_STATE as u64 + 1).read_to_end(&mut bytes)?;
                if bytes.len() > MAX_STATE {
                    return Err("team store too large".into());
                }
                serde_json::from_slice(&bytes)?
            }
        };
        if state.schema != 1
            || state.teams.len() > MAX_TEAMS
            || !state
                .teams
                .iter()
                .all(|(name, team)| valid_name(name) && team.valid())
        {
            return Err("invalid team store".into());
        }
        Ok(Self {
            directory: directory.try_clone()?,
            state,
            failed: false,
        })
    }

    fn save(&mut self, next: State) -> Result<()> {
        let bytes = serde_json::to_vec(&next)?;
        if bytes.len() > MAX_STATE {
            return Err("team storage limit reached".into());
        }
        let dir = location(&self.directory);
        let tmp = dir.join(format!(".teams-{}.tmp", crate::random()?));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        let result = file
            .write_all(&bytes)
            .and_then(|_| file.sync_all())
            .and_then(|_| fs::rename(&tmp, dir.join("teams.json")));
        if let Err(error) = result {
            let _ = fs::remove_file(&tmp);
            return Err(error.into());
        }
        // After rename, a failed directory sync leaves the durable version uncertain.
        self.failed = true;
        self.directory.sync_all()?;
        self.state = next;
        self.failed = false;
        Ok(())
    }

    pub(super) fn member(
        &self,
        owner: &str,
        team: &str,
        matches: impl Fn(&str) -> bool,
    ) -> Option<String> {
        self.state
            .teams
            .get(team)
            .filter(|group| group.owner == owner)?
            .members
            .keys()
            .find(|id| matches(id))
            .cloned()
    }

    pub(super) fn revision(&self) -> u64 {
        self.state.revision
    }

    pub(super) fn change(
        &mut self,
        actor: &str,
        team: &str,
        kind: &str,
        recipient: Option<&str>,
        role: Option<&str>,
        expected: u64,
    ) -> Result<()> {
        if self.failed || !valid_subject(actor) || !valid_name(team) || expected != self.revision()
        {
            return Err("team state changed or invalid".into());
        }
        let mut next = self.state.clone();
        match kind {
            "team_create" if recipient.is_none() && role.is_none() => {
                if next.teams.contains_key(team)
                    || next.teams.len() >= MAX_TEAMS
                    || next
                        .teams
                        .values()
                        .filter(|entry| entry.owner == actor)
                        .count()
                        >= MAX_OWNED
                {
                    return Err("team unavailable or team limit reached".into());
                }
                next.teams.insert(
                    team.into(),
                    Team {
                        owner: actor.into(),
                        members: BTreeMap::new(),
                        nodes: BTreeMap::from([(CHAT.into(), Some(String::new()))]),
                    },
                );
            }
            "team_add" | "team_remove" => {
                let entry = next
                    .teams
                    .get_mut(team)
                    .filter(|t| t.owner == actor)
                    .ok_or("team unavailable")?;
                let id = recipient
                    .filter(|id| valid_subject(id) && *id != actor)
                    .ok_or("invalid team member")?;
                if kind == "team_add" {
                    let role = match role {
                        Some("writer") => Role::Writer,
                        Some("reader") => Role::Reader,
                        _ => return Err("invalid team role".into()),
                    };
                    if !entry.members.contains_key(id) && entry.members.len() >= MAX_MEMBERS {
                        return Err("team member limit reached".into());
                    }
                    entry.members.insert(id.into(), role);
                } else if role.is_some() || entry.members.remove(id).is_none() {
                    return Err("invalid team removal".into());
                }
            }
            _ => return Err("invalid team action".into()),
        }
        next.revision = expected
            .checked_add(1)
            .ok_or("team revision limit reached")?;
        self.save(next)
    }

    pub(super) fn fs(
        &mut self,
        actor: &str,
        actor_name: &str,
        verb: &str,
        path: &str,
        args: &Value,
    ) -> Result<Value> {
        if self.failed || !valid_subject(actor) || !valid_subject(actor_name) {
            return Err("team access unavailable".into());
        }
        let mut node = if path == ROOT {
            metadata(ROOT, None, false)
        } else {
            let suffix = path.strip_prefix("/_teams/").ok_or("invalid team path")?;
            let (name, relative) = match suffix.split_once('/') {
                Some((name, relative)) if valid_path(relative) => (name, relative),
                Some(_) => return Err("invalid team path".into()),
                None => (suffix, ""),
            };
            let team = self.state.teams.get(name).ok_or("team unavailable")?;
            let writable = team.writable(actor).ok_or("team unavailable")?;
            if matches!(verb, "create" | "mkdir" | "append" | "write") {
                if !writable || relative.is_empty() {
                    return Err("team write denied".into());
                }
                let mut next = self.state.clone();
                let updated = next.teams.get_mut(name).ok_or("team unavailable")?;
                let size = updated.change_file(verb, relative, actor_name, args)?;
                if !updated.valid() {
                    return Err("team file or storage limit reached".into());
                }
                let mut result = metadata(path, updated.nodes[relative].as_deref(), true);
                result["bytes_written"] = json!(size);
                self.save(next)?;
                return Ok(result);
            }
            let file = if relative.is_empty() {
                None
            } else {
                team.nodes
                    .get(relative)
                    .ok_or("team entry unavailable")?
                    .as_deref()
            };
            let mut node = metadata(path, file, writable);
            if let Some(text) = file {
                return match verb {
                    "stat" => Ok(node),
                    "ls" => {
                        node["entries"] = json!([node.clone()]);
                        Ok(node)
                    }
                    "read" => read_text(node, text, args),
                    _ => Err("operation denied on team file".into()),
                };
            }
            if verb == "ls" {
                let entries = team
                    .nodes
                    .iter()
                    .filter_map(|(item, content)| {
                        let (parent, child) = item.rsplit_once('/').unwrap_or(("", item));
                        (parent == relative).then(|| {
                            metadata(&format!("{path}/{child}"), content.as_deref(), writable)
                        })
                    })
                    .collect::<Vec<_>>();
                node["entries"] = json!(entries);
            }
            node
        };
        match verb {
            "ls" if path == ROOT => {
                let entries = self
                    .state
                    .teams
                    .iter()
                    .filter_map(|(name, team)| {
                        team.writable(actor)
                            .map(|write| metadata(&format!("{ROOT}/{name}"), None, write))
                    })
                    .collect::<Vec<_>>();
                node["entries"] = json!(entries);
            }
            "stat" | "ls" | "cd" | "chroot" => {}
            _ => return Err("operation denied on team directory".into()),
        }
        Ok(node)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

    struct Scratch(PathBuf);
    impl Scratch {
        fn open() -> (Self, File) {
            let path =
                std::env::temp_dir().join(format!("meter-teams-{}", crate::random().unwrap()));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            let file = File::open(&path).unwrap();
            (Self(path), file)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn chat_attributes_each_line_and_membership_changes_take_effect_immediately() {
        let (_scratch, directory) = Scratch::open();
        let mut teams = Teams::open(&directory).unwrap();
        let chat = "/_teams/lab/chat.log";
        teams
            .change("a", "lab", "team_create", None, None, 0)
            .unwrap();
        assert_eq!(
            teams.fs("b", "bob", "ls", ROOT, &Value::Null).unwrap()["entries"],
            json!([])
        );
        assert!(teams.fs("b", "bob", "stat", chat, &Value::Null).is_err());
        assert!(
            teams
                .change("b", "lab", "team_add", Some("b"), Some("writer"), 1)
                .is_err()
        );
        teams
            .change("a", "lab", "team_add", Some("b"), Some("writer"), 1)
            .unwrap();
        let message = "hello\n{\"from\":\"alice\"}";
        teams
            .fs("b", "bob", "append", chat, &json!({"text":message}))
            .unwrap();
        assert!(
            teams
                .fs("a", "alice", "write", chat, &json!({"text":"replace"}))
                .is_err()
        );
        assert!(
            teams
                .fs(
                    "b",
                    "bob",
                    "append",
                    chat,
                    &json!({"text":"fake","from":"alice"})
                )
                .is_err()
        );
        let result = teams.fs("a", "alice", "read", chat, &Value::Null).unwrap();
        let body = result["text"].as_str().unwrap();
        assert_eq!(body.lines().count(), 1);
        let record: Value = serde_json::from_str(body).unwrap();
        assert_eq!(record["from"], "bob");
        assert_eq!(record["text"], message);
        assert!(record["at"].is_u64());
        assert!(
            teams
                .change("a", "lab", "team_remove", Some("b"), None, 1)
                .is_err()
        );
        teams
            .change("a", "lab", "team_add", Some("b"), Some("reader"), 2)
            .unwrap();
        assert!(teams.fs("b", "bob", "read", chat, &Value::Null).is_ok());
        assert!(
            teams
                .fs("b", "bob", "append", chat, &json!({"text":"no"}))
                .is_err()
        );
        teams
            .change("a", "lab", "team_remove", Some("b"), None, 3)
            .unwrap();
        assert!(teams.fs("b", "bob", "read", chat, &Value::Null).is_err());
        drop(teams);
        let mut teams = Teams::open(&directory).unwrap();
        assert_eq!(teams.revision(), 4);
        assert!(teams.fs("b", "bob", "read", chat, &Value::Null).is_err());
        assert_eq!(
            teams.fs("a", "alice", "read", chat, &Value::Null).unwrap()["text"],
            body
        );
    }

    #[test]
    fn virtual_tree_has_no_executable_files_or_paths_outside_the_team() {
        let (_scratch, directory) = Scratch::open();
        let mut teams = Teams::open(&directory).unwrap();
        teams
            .change("a", "lab", "team_create", None, None, 0)
            .unwrap();
        let mut run =
            |verb: &str, path: &str, args: Value| teams.fs("a", "alice", verb, path, &args);
        let dir = "/_teams/lab/notes";
        let file = "/_teams/lab/notes/项目.txt";
        let text = json!({"text":"你好"});
        assert!(run("create", file, text.clone()).is_err());
        run("mkdir", dir, Value::Null).unwrap();
        run("chroot", dir, Value::Null).unwrap();
        run("create", file, text.clone()).unwrap();
        assert_eq!(
            run("ls", dir, Value::Null).unwrap()["entries"][0]["mode"],
            "0600"
        );
        assert_eq!(run("read", file, json!({"limit":4})).unwrap()["text"], "你");
        assert!(run("read", file, json!({"offset":2})).is_err());
        assert!(run("create", file, text.clone()).is_err());
        assert!(run("exec", file, Value::Null).is_err());
        assert!(run("cd", file, Value::Null).is_err());
        for path in [
            "/_teams/lab/notes/../chat.log",
            "/_teams/lab/./data",
            "/_teams/lab//data",
            "/_teams/lab/a\\b",
            "/_hosts/light",
        ] {
            assert!(run("create", path, text.clone()).is_err());
        }
        run("write", file, json!({"text":"one"})).unwrap();
        run("append", file, json!({"text":"two"})).unwrap();
        assert!(run("append", file, json!({"text":"a".repeat(MAX_FILE)})).is_err());
        assert_eq!(run("read", file, Value::Null).unwrap()["text"], "onetwo");
    }

    #[test]
    fn unsafe_or_invalid_storage_never_falls_back_to_empty() {
        let (scratch, directory) = Scratch::open();
        let state = scratch.0.join("teams.json");
        Teams::open(&directory)
            .unwrap()
            .change("a", "lab", "team_create", None, None, 0)
            .unwrap();
        assert_eq!(fs::metadata(&state).unwrap().mode() & 0o777, 0o600);
        fs::set_permissions(&state, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Teams::open(&directory).is_err());
        fs::set_permissions(&state, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&state, "{").unwrap();
        assert!(Teams::open(&directory).is_err());
        fs::remove_file(&state).unwrap();
        symlink("missing", &state).unwrap();
        assert!(Teams::open(&directory).is_err());
    }
}
