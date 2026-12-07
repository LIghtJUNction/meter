//! A dedicated bare cache. No checkout, user Git configuration, or SSH agent.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::fd::AsRawFd,
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Component, Path, PathBuf},
    process::{ExitStatus, Stdio},
    sync::Arc,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::Command,
};

use super::{ApiResult, Config, Document, EditForm, Failure, MAX_DOCUMENT, MAX_RESPONSE};

const BARE_CONFIG: &[u8] =
    b"[core]\n\trepositoryformatversion = 0\n\tbare = true\n\tlogallrefupdates = false\n";
const CACHE_HEAD: &str = "refs/meter-docs/head";
const AUTHOR_NAME: &str = "Meter Docs";
const AUTHOR_EMAIL: &str = "docs@ssmcp.invalid";

pub(super) struct Repository {
    cache: PathBuf,
    directory: PathBuf,
    remote: String,
    ssh: String,
    lease: Arc<File>,
    processes: Arc<tokio::sync::Mutex<()>>,
    #[cfg(test)]
    local_transport: bool,
    #[cfg(test)]
    timeout: std::time::Duration,
}

struct Output {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

struct Running {
    child: Option<tokio::process::Child>,
    group: u32,
    directory: PathBuf,
    index: Option<PathBuf>,
    lease: Arc<File>,
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Running {
    fn kill_group(&self) {
        if self.group != 0 {
            unsafe {
                libc::kill(-(self.group as i32), libc::SIGKILL);
            }
        }
    }

    async fn stop(&mut self) {
        self.kill_group();
        if let Some(child) = &mut self.child {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        self.child = None;
        self.group = 0;
        let _ = cleanup_locks(&self.directory);
        if let Some(index) = &self.index {
            clear_index(index);
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        self.kill_group();
        let directory = self.directory.clone();
        let index = self.index.clone();
        let lease = self.lease.clone();
        let guard = self.guard.take();
        // Cancelling the HTTP future must not release serialization before Git
        // exits. The reaper owns both locks until the child is reaped and only
        // this managed cache's known lock files have been removed.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = child.kill().await;
                let _ = child.wait().await;
                let _ = cleanup_locks(&directory);
                if let Some(index) = index {
                    clear_index(&index);
                }
                drop(guard);
                drop(lease);
            });
        } else {
            let _ = child.start_kill();
        }
    }
}

struct Index(PathBuf);

impl Drop for Index {
    fn drop(&mut self) {
        clear_index(&self.0);
    }
}

fn clear_index(index: &Path) {
    let _ = remove_lock(index);
    let _ = remove_lock(&index.with_extension("lock"));
}

fn remove_lock(path: &Path) -> crate::Result<()> {
    checked_path(path)?;
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_file() || metadata.uid() != unsafe { libc::geteuid() } {
        return Err(
            "docs cache lock must be a service-owned regular file, without symlinks".into(),
        );
    }
    fs::remove_file(path)?;
    Ok(())
}

fn cleanup_locks(directory: &Path) -> crate::Result<()> {
    // No recursive scan, hooks, remote repository paths, or arbitrary *.lock
    // files. These are the locks our fetch of one private ref can leave behind.
    for name in [
        "shallow.lock",
        "refs/meter-docs/head.lock",
        "packed-refs.lock",
    ] {
        remove_lock(&directory.join(name))?;
    }
    Ok(())
}

struct Entry {
    mode: String,
    kind: String,
    sha: String,
    name: Vec<u8>,
}

impl Entry {
    fn regular(&self) -> bool {
        matches!(self.mode.as_str(), "100644" | "100755") && self.kind == "blob"
    }

    fn tree(&self) -> bool {
        self.mode == "040000" && self.kind == "tree"
    }
}

pub(super) fn valid_branch(branch: &str) -> bool {
    !branch.is_empty()
        && branch.len() <= 200
        && branch != "@"
        && !branch.starts_with('-')
        && !branch.ends_with('.')
        && !branch.contains("..")
        && !branch.contains("@{")
        && !branch
            .bytes()
            .any(|b| b <= b' ' || b == 127 || b"~^:?*[\\".contains(&b))
        && branch
            .split('/')
            .all(|part| !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock"))
}

fn checked_path(path: &Path) -> crate::Result<()> {
    let text = path.to_str().ok_or("docs SSH paths must be UTF-8")?;
    if !path.is_absolute()
        || path.components().any(|part| matches!(part, Component::ParentDir | Component::CurDir))
        || text.chars().any(char::is_control)
        // OpenSSH expands these even after shell quoting. Quoted SSH options
        // below support spaces and apostrophes without permitting expansion.
        || text.contains(['%', '$', '"', '\\'])
        || path.ancestors().any(|parent| fs::symlink_metadata(parent).is_ok_and(|m| m.is_symlink()))
    {
        return Err("docs SSH paths must be absolute, without symlinks, '..', control or SSH expansion characters".into());
    }
    Ok(())
}

fn credential(path: &Path, private: bool) -> crate::Result<()> {
    checked_path(path)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let metadata = file.metadata()?;
    let uid = unsafe { libc::geteuid() };
    if !metadata.is_file()
        || (metadata.uid() != uid && metadata.uid() != 0)
        || metadata.mode() & (if private { 0o077 } else { 0o022 }) != 0
        || metadata.len() == 0
    {
        return Err("docs SSH credentials must be readable regular files owned by the service or root; private keys must be owner-only and known_hosts must not be group/world writable".into());
    }
    Ok(())
}

fn private_directory(path: &Path) -> crate::Result<()> {
    checked_path(path)?;
    if !path.exists() {
        fs::DirBuilder::new().mode(0o700).create(path)?;
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o700
    {
        return Err("docs cache directories must be service-owned and mode 0700".into());
    }
    Ok(())
}

fn fixed_file(path: &Path, expected: &[u8]) -> crate::Result<()> {
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(mut file) => file.write_all(expected)?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let mut file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(path)?;
            let metadata = file.metadata()?;
            if !metadata.is_file()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o077 != 0
            {
                return Err("docs cache files must be service-owned regular files with owner-only permissions".into());
            }
            let mut bytes = Vec::new();
            Read::by_ref(&mut file)
                .take(expected.len() as u64 + 1)
                .read_to_end(&mut bytes)?;
            if bytes != expected {
                return Err("docs cache belongs to another configuration or contains an unsupported Git configuration".into());
            }
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

impl Repository {
    pub(super) fn open(config: &Config) -> crate::Result<Self> {
        let key = config
            .ssh_key_file
            .as_deref()
            .ok_or("docs.git_ssh requires ssh_key_file")?;
        let known_hosts = config
            .known_hosts_file
            .as_deref()
            .ok_or("docs.git_ssh requires known_hosts_file")?;
        let cache = config
            .cache_dir
            .as_deref()
            .ok_or("docs.git_ssh requires cache_dir")?;
        credential(key, true)?;
        credential(known_hosts, false)?;
        private_directory(cache)?;
        for binary in ["/usr/bin/git", "/usr/bin/ssh"] {
            let metadata = fs::metadata(binary)?;
            if !metadata.is_file() || metadata.mode() & 0o111 == 0 {
                return Err("docs.git_ssh requires /usr/bin/git and /usr/bin/ssh".into());
            }
        }
        let lease = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(cache.join("cache.lock"))?;
        let metadata = lease.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
        {
            return Err("docs cache lock must be a service-owned private regular file".into());
        }
        if unsafe { libc::flock(lease.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("docs cache_dir already belongs to a running instance".into());
        }
        let identity = cache.join("identity");
        if !identity.exists()
            && fs::read_dir(cache)?
                .any(|entry| entry.map_or(true, |entry| entry.file_name() != "cache.lock"))
        {
            return Err("docs cache_dir must be empty on its first use".into());
        }
        fixed_file(
            &identity,
            format!(
                "meter-docs-git-ssh-v1\n{}\n{}\n{}\n",
                config.repository, config.branch, config.content_root
            )
            .as_bytes(),
        )?;
        let directory = cache.join("repo.git");
        // A minimal bare layout avoids adopting any templates or local config.
        // Git writes only objects and refs; there is never a working directory.
        private_directory(&directory)?;
        private_directory(&directory.join("objects"))?;
        private_directory(&directory.join("refs"))?;
        fixed_file(&directory.join("config"), BARE_CONFIG)?;
        fixed_file(
            &directory.join("HEAD"),
            format!("ref: {CACHE_HEAD}\n").as_bytes(),
        )?;
        cleanup_locks(&directory)?;
        let known_hosts = shell_quote(&format!(
            "UserKnownHostsFile=\"{}\"",
            known_hosts.to_str().expect("validated path")
        ));
        let ssh = format!(
            "/usr/bin/ssh -F /dev/null -oBatchMode=yes -oIdentitiesOnly=yes -oIdentityFile=none -oIdentityAgent=none -oStrictHostKeyChecking=yes -oGlobalKnownHostsFile=/dev/null -o {known_hosts} -oUpdateHostKeys=no -oVerifyHostKeyDNS=no -oPasswordAuthentication=no -oKbdInteractiveAuthentication=no -oPreferredAuthentications=publickey -oForwardAgent=no -oForwardX11=no -oClearAllForwardings=yes -oPermitLocalCommand=no -oProxyCommand=none -oProxyJump=none -oControlMaster=no -oControlPath=none -oConnectTimeout=10 -oConnectionAttempts=1 -i {}",
            shell_quote(key.to_str().expect("validated path")),
        );
        Ok(Self {
            cache: cache.to_owned(),
            directory,
            remote: format!("ssh://git@github.com/{}.git", config.repository),
            ssh,
            lease: Arc::new(lease),
            processes: Arc::new(tokio::sync::Mutex::new(())),
            #[cfg(test)]
            local_transport: false,
            #[cfg(test)]
            timeout: crate::IO_TIMEOUT,
        })
    }

    fn command(&self, args: &[&str], index: Option<&Path>) -> Command {
        let mut command = Command::new("/usr/bin/git");
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_SSH_COMMAND", &self.ssh)
            .env("GIT_SSH_VARIANT", "ssh")
            .env("GIT_ALLOW_PROTOCOL", "ssh")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_LITERAL_PATHSPECS", "1")
            .env("GIT_AUTHOR_NAME", AUTHOR_NAME)
            .env("GIT_AUTHOR_EMAIL", AUTHOR_EMAIL)
            .env("GIT_COMMITTER_NAME", AUTHOR_NAME)
            .env("GIT_COMMITTER_EMAIL", AUTHOR_EMAIL)
            .args([
                "--no-pager",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.attributesFile=/dev/null",
                "-c",
                "commit.gpgSign=false",
                "-c",
                "tag.gpgSign=false",
                "-c",
                "gc.auto=0",
                "-c",
                "maintenance.auto=false",
                "-c",
                "protocol.allow=never",
                "-c",
                "protocol.ssh.allow=always",
                "-c",
                "submodule.recurse=false",
            ])
            .arg("--git-dir")
            .arg(&self.directory)
            .args(args)
            .current_dir(&self.cache)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        command.as_std_mut().process_group(0);
        let lease_fd = self.lease.as_raw_fd();
        // A Git child surviving an abrupt server exit must retain cache
        // ownership until it exits; a restarted server cannot race its writes.
        unsafe {
            command.as_std_mut().pre_exec(move || {
                let flags = libc::fcntl(lease_fd, libc::F_GETFD);
                if flags < 0 || libc::fcntl(lease_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        if let Some(index) = index {
            command.env("GIT_INDEX_FILE", index);
        }
        #[cfg(test)]
        if self.local_transport {
            command.env("GIT_ALLOW_PROTOCOL", "file");
        }
        command
    }

    async fn run(
        &self,
        args: &[&str],
        input: &[u8],
        index: Option<&Path>,
        limit: usize,
    ) -> ApiResult<Output> {
        let guard = tokio::time::timeout(crate::IO_TIMEOUT, self.processes.clone().lock_owned())
            .await
            .map_err(|_| Failure::Unavailable)?;
        cleanup_locks(&self.directory).map_err(|_| Failure::Unavailable)?;
        let child = self
            .command(args, index)
            .spawn()
            .map_err(|_| Failure::Unavailable)?;
        let group = child.id().ok_or(Failure::Unavailable)?;
        let mut running = Running {
            child: Some(child),
            group,
            directory: self.directory.clone(),
            index: index.map(Path::to_owned),
            lease: self.lease.clone(),
            guard: Some(guard),
        };
        let child = running.child.as_mut().expect("running child");
        let mut stdin = child.stdin.take().ok_or(Failure::Unavailable)?;
        let stdout = child.stdout.take().ok_or(Failure::Unavailable)?;
        let stderr = child.stderr.take().ok_or(Failure::Unavailable)?;
        #[cfg(not(test))]
        let timeout = crate::IO_TIMEOUT;
        #[cfg(test)]
        let timeout = self.timeout;
        let result = tokio::time::timeout(timeout, async {
            tokio::try_join!(
                async move {
                    stdin.write_all(input).await?;
                    drop(stdin);
                    Ok::<(), io::Error>(())
                },
                bounded(stdout, limit),
                bounded(stderr, MAX_RESPONSE),
                child.wait(),
            )
        })
        .await;
        match result {
            Ok(Ok(((), stdout, stderr, status))) => {
                running.child = None;
                running.group = 0;
                cleanup_locks(&self.directory).map_err(|_| Failure::Unavailable)?;
                Ok(Output {
                    status,
                    stdout,
                    stderr,
                })
            }
            _ => {
                running.stop().await;
                Err(Failure::Unavailable)
            }
        }
    }

    async fn successful(
        &self,
        args: &[&str],
        input: &[u8],
        index: Option<&Path>,
        limit: usize,
    ) -> ApiResult<Vec<u8>> {
        let output = self.run(args, input, index, limit).await?;
        if !output.status.success() {
            return Err(Failure::Unavailable);
        }
        Ok(output.stdout)
    }

    async fn fetch(&self, config: &Config) -> ApiResult<String> {
        let refspec = format!("+refs/heads/{}:{CACHE_HEAD}", config.branch);
        self.successful(
            &[
                "fetch",
                "--quiet",
                "--depth=1",
                "--no-tags",
                "--no-recurse-submodules",
                "--no-write-fetch-head",
                "--no-auto-maintenance",
                &self.remote,
                &refspec,
            ],
            &[],
            None,
            MAX_RESPONSE,
        )
        .await?;
        sha(&self
            .successful(
                &["rev-parse", "--verify", &format!("{CACHE_HEAD}^{{commit}}")],
                &[],
                None,
                128,
            )
            .await?)
    }

    async fn entry(&self, head: &str, path: &str) -> ApiResult<Option<Entry>> {
        let mut tree = head.to_owned();
        let parts: Vec<_> = path.split('/').collect();
        for (index, part) in parts.iter().enumerate() {
            let bytes = self
                .successful(
                    &["ls-tree", "-z", &tree, "--", part],
                    &[],
                    None,
                    MAX_RESPONSE,
                )
                .await?;
            let mut entries = entries(&bytes)?;
            if entries.is_empty() {
                return Ok(None);
            }
            if entries.len() != 1 || entries[0].name != part.as_bytes() {
                return Err(Failure::Unavailable);
            }
            let entry = entries.remove(0);
            if index + 1 == parts.len() {
                return Ok(Some(entry));
            }
            if !entry.tree() {
                return Err(Failure::Invalid);
            }
            tree = entry.sha;
        }
        Err(Failure::Invalid)
    }

    pub(super) async fn list(&self, config: &Config, locale: &str) -> ApiResult<Vec<String>> {
        let head = self.fetch(config).await?;
        let directory = self
            .entry(&head, &format!("{}/{locale}", config.content_root))
            .await?
            .ok_or(Failure::NotFound)?;
        if !directory.tree() {
            return Err(Failure::Invalid);
        }
        let bytes = self
            .successful(&["ls-tree", "-z", &directory.sha], &[], None, MAX_RESPONSE)
            .await?;
        let mut names: Vec<_> = entries(&bytes)?
            .into_iter()
            .filter(|entry| entry.regular())
            .filter_map(|entry| String::from_utf8(entry.name).ok())
            .filter(|name| name.ends_with(".md"))
            .filter_map(|name| super::slug(&name).map(str::to_owned))
            .collect();
        names.sort();
        Ok(names)
    }

    pub(super) async fn document(
        &self,
        config: &Config,
        locale: &str,
        name: &str,
    ) -> ApiResult<Document> {
        let head = self.fetch(config).await?;
        let entry = self
            .entry(
                &head,
                &format!("{}/{locale}/{name}.md", config.content_root),
            )
            .await?
            .ok_or(Failure::NotFound)?;
        if !entry.regular() {
            return Err(Failure::Invalid);
        }
        let size = self
            .successful(&["cat-file", "-s", &entry.sha], &[], None, 32)
            .await?;
        let size: usize = std::str::from_utf8(&size)
            .ok()
            .and_then(|size| size.trim().parse().ok())
            .ok_or(Failure::Unavailable)?;
        if size > MAX_DOCUMENT {
            return Err(Failure::Unavailable);
        }
        let bytes = self
            .successful(&["cat-file", "blob", &entry.sha], &[], None, MAX_DOCUMENT)
            .await?;
        Ok(Document {
            sha: entry.sha,
            markdown: String::from_utf8(bytes).map_err(|_| Failure::Unavailable)?,
        })
    }

    pub(super) async fn save(
        &self,
        config: &Config,
        locale: &str,
        form: &EditForm,
        subject: &str,
    ) -> ApiResult<String> {
        let head = self.fetch(config).await?;
        let path = format!("{}/{locale}/{}.md", config.content_root, form.slug);
        let previous = self.entry(&head, &path).await?;
        if previous.as_ref().is_some_and(|entry| !entry.regular()) {
            return Err(Failure::Invalid);
        }
        if previous.as_ref().map(|entry| entry.sha.as_str())
            != (!form.sha.is_empty()).then_some(form.sha.as_str())
        {
            return Err(Failure::Conflict);
        }
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| Failure::Unavailable)?;
        let index = Index(
            self.cache
                .join(format!("index-{}", data_encoding::HEXLOWER.encode(&random))),
        );
        self.successful(&["read-tree", &head], &[], Some(&index.0), MAX_RESPONSE)
            .await?;
        let blob = sha(&self
            .successful(
                &["hash-object", "-w", "--stdin", "--no-filters"],
                form.content.as_bytes(),
                None,
                128,
            )
            .await?)?;
        let mode = previous
            .as_ref()
            .map_or("100644", |entry| entry.mode.as_str());
        self.successful(
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("{mode},{blob},{path}"),
            ],
            &[],
            Some(&index.0),
            MAX_RESPONSE,
        )
        .await?;
        let tree = sha(&self
            .successful(&["write-tree"], &[], Some(&index.0), 128)
            .await?)?;
        let message = super::commit_message(locale, form, subject);
        let commit = sha(&self
            .successful(
                &["commit-tree", &tree, "-p", &head, "-F", "-"],
                message.as_bytes(),
                None,
                128,
            )
            .await?)?;
        // Never force or retry a push. A concurrent branch change preserves the draft.
        let destination = format!("refs/heads/{}", config.branch);
        let output = self
            .run(
                &[
                    "push",
                    "--porcelain",
                    "--no-verify",
                    "--recurse-submodules=no",
                    &self.remote,
                    &format!("{commit}:{destination}"),
                ],
                &[],
                None,
                MAX_RESPONSE,
            )
            .await
            .map_err(|_| Failure::Uncertain)?;
        pushed(&output, &destination)?;
        Ok(commit)
    }
}

async fn bounded(reader: impl AsyncRead + Unpin, maximum: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() > maximum {
        return Err(io::Error::other("Git output exceeds its limit"));
    }
    Ok(bytes)
}

fn sha(bytes: &[u8]) -> ApiResult<String> {
    let value = std::str::from_utf8(bytes)
        .map_err(|_| Failure::Unavailable)?
        .trim();
    if !super::valid_sha(value) {
        return Err(Failure::Unavailable);
    }
    Ok(value.to_owned())
}

fn entries(bytes: &[u8]) -> ApiResult<Vec<Entry>> {
    let mut result = Vec::new();
    for record in bytes
        .split(|byte| *byte == 0)
        .filter(|record| !record.is_empty())
    {
        let tab = record
            .iter()
            .position(|byte| *byte == b'\t')
            .ok_or(Failure::Unavailable)?;
        let fields: Vec<_> = std::str::from_utf8(&record[..tab])
            .map_err(|_| Failure::Unavailable)?
            .split(' ')
            .collect();
        if fields.len() != 3 || !super::valid_sha(fields[2]) {
            return Err(Failure::Unavailable);
        }
        result.push(Entry {
            mode: fields[0].into(),
            kind: fields[1].into(),
            sha: fields[2].into(),
            name: record[tab + 1..].to_vec(),
        });
    }
    Ok(result)
}

fn pushed(output: &Output, destination: &str) -> ApiResult<()> {
    let text = std::str::from_utf8(&output.stdout).map_err(|_| Failure::Uncertain)?;
    let statuses: Vec<_> = text
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split('\t').collect();
            (fields.len() == 3
                && fields[1]
                    .split_once(':')
                    .is_some_and(|(_, target)| target == destination))
            .then_some(fields)
        })
        .collect();
    if statuses.len() != 1 {
        return Err(Failure::Uncertain);
    }
    let fields = &statuses[0];
    if output.status.success() && matches!(fields[0], " " | "*" | "=") {
        return Ok(());
    }
    if fields[0] == "!"
        && (fields[2].starts_with("[rejected]") || fields[2].starts_with("[remote rejected]"))
    {
        return Err(Failure::Conflict);
    }
    // stderr may contain repository details; never expose it or credential paths.
    let _ = &output.stderr;
    Err(Failure::Uncertain)
}

#[cfg(test)]
#[path = "docs-git-tests.rs"]
mod tests;
