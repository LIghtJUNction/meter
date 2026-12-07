use super::super::{Backend, Repository as DocsRepository, Storage};
use super::*;
use std::os::unix::{fs::PermissionsExt, process::ExitStatusExt};

struct Fixture {
    root: PathBuf,
    remote: PathBuf,
    docs: DocsRepository,
}

fn local_git(remote: &Path, index: &Path, args: &[&str], input: &[u8]) -> String {
    let mut command = std::process::Command::new("/usr/bin/git");
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .env("GIT_INDEX_FILE", index)
        .arg("--git-dir")
        .arg(remote)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .trim_end()
        .to_owned()
}

impl Fixture {
    fn new() -> Self {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).unwrap();
        let root = std::env::temp_dir().join(format!(
            "meter-docs-git-{}",
            data_encoding::HEXLOWER.encode(&random)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let remote = root.join("remote.git");
        let index = root.join("fixture-index");
        local_git(
            &remote,
            &index,
            &[
                "init",
                "--bare",
                "--quiet",
                "--template=",
                "--initial-branch=main",
            ],
            &[],
        );
        local_git(&remote, &index, &["read-tree", "--empty"], &[]);
        for (path, content, mode) in [
            ("README.md", "Unrelated README\n", "100644"),
            (".github/workflows/ci.yml", "Unrelated workflow\n", "100644"),
            ("docs/en/start-here.md", "# First\n", "100644"),
            ("docs/en/ignore.txt", "Not a document\n", "100644"),
            ("docs/zh-CN/start-here.md", "# 开始\n", "100644"),
            ("docs/en/linked.md", "../../README.md", "120000"),
            ("linked-root", "docs", "120000"),
        ] {
            let blob = local_git(
                &remote,
                &index,
                &["hash-object", "-w", "--stdin"],
                content.as_bytes(),
            );
            local_git(
                &remote,
                &index,
                &[
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    &format!("{mode},{blob},{path}"),
                ],
                &[],
            );
        }
        let tree = local_git(&remote, &index, &["write-tree"], &[]);
        let parent = local_git(
            &remote,
            &index,
            &["commit-tree", &tree, "-F", "-"],
            b"Initial fixture\n",
        );
        local_git(
            &remote,
            &index,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{parent},docs/en/module.md"),
            ],
            &[],
        );
        let blob = local_git(
            &remote,
            &index,
            &["hash-object", "-w", "--stdin"],
            &vec![b'x'; MAX_DOCUMENT + 1],
        );
        local_git(
            &remote,
            &index,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("100644,{blob},docs/en/oversized.md"),
            ],
            &[],
        );
        let tree = local_git(&remote, &index, &["write-tree"], &[]);
        let commit = local_git(
            &remote,
            &index,
            &["commit-tree", &tree, "-p", &parent, "-F", "-"],
            b"Fixture entries\n",
        );
        local_git(
            &remote,
            &index,
            &["update-ref", "refs/heads/main", &commit],
            &[],
        );
        let key = root.join("deploy key's file");
        let known_hosts = root.join("known hosts' file");
        fs::write(&key, "test-only key placeholder\n").unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&known_hosts, "test-only known host placeholder\n").unwrap();
        fs::set_permissions(&known_hosts, fs::Permissions::from_mode(0o600)).unwrap();
        let config = Config {
            backend: Backend::GitSsh,
            repository: "example/documentation".into(),
            branch: "main".into(),
            content_root: "docs".into(),
            token_env: None,
            ssh_key_file: Some(key),
            known_hosts_file: Some(known_hosts),
            cache_dir: Some(root.join("cache")),
            default_locale: "en".into(),
            locales: vec!["en".into(), "zh-CN".into()],
        };
        config.validate().unwrap();
        let mut backend = Repository::open(&config).unwrap();
        backend.remote = remote.to_str().unwrap().to_owned();
        backend.local_transport = true;
        let docs = DocsRepository {
            config,
            storage: Storage::GitSsh(backend),
            writes: tokio::sync::Mutex::new(()),
        };
        Self { root, remote, docs }
    }

    fn git(&self, args: &[&str]) -> String {
        local_git(&self.remote, &self.root.join("fixture-index"), args, &[])
    }

    fn backend(&self) -> &Repository {
        let Storage::GitSsh(backend) = &self.docs.storage else {
            unreachable!()
        };
        backend
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn form(slug: &str) -> EditForm {
    EditForm {
        slug: slug.into(),
        content: "# New\n\n正文\n".into(),
        message: "Add guide".into(),
        sha: String::new(),
        confirm: "commit".into(),
    }
}

#[tokio::test]
async fn bare_reads_enforce_document_modes_paths_and_size() {
    let fixture = Fixture::new();
    assert_eq!(
        fixture.docs.list("en").await.unwrap(),
        ["oversized", "start-here"]
    );
    let document = fixture.docs.document("en", "start-here").await.unwrap();
    assert_eq!(document.markdown, "# First\n");
    assert_eq!(
        document.sha,
        fixture.git(&["rev-parse", "main:docs/en/start-here.md"])
    );
    for name in ["linked", "module"] {
        assert!(matches!(
            fixture.docs.document("en", name).await,
            Err(Failure::Invalid)
        ));
        assert!(matches!(
            fixture.docs.save("en", &form(name), "account").await,
            Err(Failure::Invalid)
        ));
    }
    assert!(matches!(
        fixture.docs.document("en", "oversized").await,
        Err(Failure::Unavailable)
    ));
    assert!(matches!(
        fixture.docs.document("en", "../README").await,
        Err(Failure::Invalid)
    ));
    assert!(matches!(
        fixture.docs.list("../../outside").await,
        Err(Failure::Invalid)
    ));
    let head = fixture.backend().fetch(&fixture.docs.config).await.unwrap();
    assert!(matches!(
        fixture
            .backend()
            .entry(&head, "linked-root/en/start-here.md")
            .await,
        Err(Failure::Invalid)
    ));
    assert!(matches!(
        fixture
            .backend()
            .entry(&head, "docs/en/module.md/child")
            .await,
        Err(Failure::Invalid)
    ));
}

#[tokio::test]
async fn bare_create_update_and_stale_sha_change_only_the_requested_file() {
    let fixture = Fixture::new();
    let before = fixture.git(&["rev-parse", "main"]);
    let create = form("new-guide");
    let created = fixture
        .docs
        .save("en", &create, "github:1234")
        .await
        .unwrap();
    assert_eq!(fixture.git(&["rev-parse", "main"]), created);
    assert_eq!(fixture.git(&["rev-parse", "main^1"]), before);
    assert_eq!(
        fixture.git(&["diff-tree", "--no-commit-id", "--name-only", "-r", &created]),
        "docs/en/new-guide.md"
    );
    assert_eq!(
        fixture.git(&["show", "main:docs/en/new-guide.md"]),
        create.content.trim_end()
    );
    let attribution = fixture.git(&["log", "-1", "--format=%an%n%ae%n%cn%n%ce%n%B"]);
    assert!(
        attribution.starts_with("Meter Docs\ndocs@ssmcp.invalid\nMeter Docs\ndocs@ssmcp.invalid\n")
    );
    assert!(attribution.contains("Submitted through SSMCP by account github:1234."));
    let original = fixture.docs.document("en", "start-here").await.unwrap();
    let mut edit = form("start-here");
    edit.sha = original.sha;
    let updated = fixture.docs.save("en", &edit, "github:5678").await.unwrap();
    assert_eq!(
        fixture.git(&["diff-tree", "--no-commit-id", "--name-only", "-r", &updated]),
        "docs/en/start-here.md"
    );
    for unchanged in [
        "README.md",
        ".github/workflows/ci.yml",
        "docs/zh-CN/start-here.md",
        "docs/en/linked.md",
        "docs/en/module.md",
    ] {
        assert_eq!(
            fixture.git(&["rev-parse", &format!("{before}:{unchanged}")]),
            fixture.git(&["rev-parse", &format!("main:{unchanged}")])
        );
    }
    edit.content = "# Stale editor\n".into();
    assert!(matches!(
        fixture.docs.save("en", &edit, "github:1234").await,
        Err(Failure::Conflict)
    ));
    assert!(matches!(
        fixture.docs.save("en", &create, "github:1234").await,
        Err(Failure::Conflict)
    ));
    assert_eq!(fixture.git(&["rev-parse", "main"]), updated);
    assert_eq!(edit.content, "# Stale editor\n");
    assert!(!fixture.backend().directory.join("index").exists());
    assert!(
        !fs::read_dir(&fixture.backend().cache)
            .unwrap()
            .any(|entry| entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("index-"))
    );
}

#[tokio::test]
async fn rejected_push_is_not_retried_or_reported_as_saved() {
    let fixture = Fixture::new();
    let hooks = fixture.remote.join("hooks");
    fs::create_dir_all(&hooks).unwrap();
    let attempts = fixture.root.join("push-attempts");
    let hook = hooks.join("pre-receive");
    fs::write(
        &hook,
        format!(
            "#!/bin/sh\nprintf 'attempt\\n' >> {}\nexit 1\n",
            shell_quote(attempts.to_str().unwrap())
        ),
    )
    .unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o700)).unwrap();
    let before = fixture.git(&["rev-parse", "main"]);
    assert!(matches!(
        fixture.docs.save("en", &form("rejected"), "account").await,
        Err(Failure::Conflict)
    ));
    assert_eq!(fixture.git(&["rev-parse", "main"]), before);
    assert_eq!(fs::read_to_string(attempts).unwrap(), "attempt\n");
}

#[tokio::test]
async fn a_push_timeout_after_acceptance_is_uncertain_and_never_retried() {
    let mut fixture = Fixture::new();
    let Storage::GitSsh(backend) = &mut fixture.docs.storage else {
        unreachable!()
    };
    backend.timeout = std::time::Duration::from_secs(1);
    let hooks = fixture.remote.join("hooks");
    fs::create_dir_all(&hooks).unwrap();
    let attempts = fixture.root.join("accepted-attempts");
    let hook = hooks.join("post-receive");
    fs::write(
        &hook,
        format!(
            "#!/bin/sh\nprintf 'accepted\\n' >> {}\nsleep 3\n",
            shell_quote(attempts.to_str().unwrap())
        ),
    )
    .unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o700)).unwrap();
    let before = fixture.git(&["rev-parse", "main"]);
    assert!(matches!(
        fixture.docs.save("en", &form("uncertain"), "account").await,
        Err(Failure::Uncertain)
    ));
    assert_ne!(
        fixture.git(&["rev-parse", "main"]),
        before,
        "the remote accepted this write before the response timed out"
    );
    assert_eq!(
        fixture.git(&["show", "main:docs/en/uncertain.md"]),
        form("uncertain").content.trim_end()
    );
    assert_eq!(fs::read_to_string(attempts).unwrap(), "accepted\n");
}

#[test]
fn backend_config_credentials_and_cache_ownership_are_explicit() {
    let fixture = Fixture::new();
    assert!(
        Repository::open(&fixture.docs.config).is_err(),
        "a second process instance must not share this cache"
    );
    let mut config = fixture.docs.config.clone();
    config.token_env = Some("TOKEN".into());
    assert!(config.validate().is_err());
    config.token_env = None;
    config.ssh_key_file = None;
    assert!(config.validate().is_err());
    config = fixture.docs.config.clone();
    config.backend = Backend::GithubRest;
    config.token_env = Some("TOKEN".into());
    assert!(
        config.validate().is_err(),
        "REST must not silently ignore SSH credentials"
    );
    for branch in [
        "-main",
        "../main",
        "main:other",
        "main.lock",
        "main//other",
        "main@{1}",
        "main ",
        "main~1",
    ] {
        assert!(!valid_branch(branch), "{branch}");
    }
    for branch in ["main", "docs/main", "release-1.0", "feature_name"] {
        assert!(valid_branch(branch), "{branch}");
    }
    for path in [
        "relative/key",
        "/tmp/../key",
        "/tmp/%h",
        "/tmp/${HOME}",
        "/tmp/quote\"key",
        "/tmp/a\\key",
    ] {
        assert!(checked_path(Path::new(path)).is_err(), "{path}");
    }
    fs::set_permissions(
        fixture.docs.config.ssh_key_file.as_ref().unwrap(),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert!(credential(fixture.docs.config.ssh_key_file.as_ref().unwrap(), true).is_err());
    let legacy: Config = toml::from_str(
        "repository='owner/docs'\nbranch='main'\ncontent_root='docs'\ntoken_env='DOCS_TOKEN'\n",
    )
    .unwrap();
    legacy.validate().unwrap();
    assert!(matches!(legacy.backend, Backend::GithubRest));
}

#[test]
fn ssh_paths_with_spaces_and_apostrophes_are_literal_and_host_checks_remain_enabled() {
    let fixture = Fixture::new();
    let output = std::process::Command::new("/bin/sh")
        .args([
            "-c",
            &format!("{} -G git@github.com", fixture.backend().ssh),
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    for expected in [
        "hostname github.com",
        "batchmode yes",
        "identitiesonly yes",
        "stricthostkeychecking true",
        "identityagent none",
    ] {
        assert!(
            text.lines().any(|line| line == expected),
            "missing {expected}"
        );
    }
    assert!(text.lines().any(|line| line
        == format!(
            "identityfile {}",
            fixture.docs.config.ssh_key_file.as_ref().unwrap().display()
        )));
    assert!(text.lines().any(|line| {
        line == format!(
            "userknownhostsfile {}",
            fixture
                .docs
                .config
                .known_hosts_file
                .as_ref()
                .unwrap()
                .display()
        )
    }));
    fs::remove_file(fixture.docs.config.ssh_key_file.as_ref().unwrap()).unwrap();
    let output = std::process::Command::new("/bin/sh")
        .args([
            "-c",
            &format!("{} -G git@github.com", fixture.backend().ssh),
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        text.lines()
            .filter(|line| line.starts_with("identityfile "))
            .collect::<Vec<_>>(),
        ["identityfile none"],
        "a missing configured key must not fall back to personal default keys"
    );
}

#[test]
fn push_outcomes_require_the_exact_target_and_confirmed_status() {
    let target = "refs/heads/main";
    for (status, report, expected) in [
        (0, " \t123:refs/heads/main\told..new\n", "saved"),
        (
            1,
            "!\t123:refs/heads/main\t[rejected] (fetch first)\n",
            "conflict",
        ),
        (
            1,
            "!\t123:refs/heads/main\t[remote rejected] (hook declined)\n",
            "conflict",
        ),
        (
            1,
            "!\t123:refs/heads/main\t[remote failure] (remote failed to report status)\n",
            "uncertain",
        ),
        (1, " \t123:refs/heads/main\told..new\n", "uncertain"),
        (0, " \t123:refs/heads/other\told..new\n", "uncertain"),
        (0, "", "uncertain"),
    ] {
        let output = Output {
            status: ExitStatus::from_raw(status << 8),
            stdout: report.as_bytes().to_vec(),
            stderr: Vec::new(),
        };
        let actual = match pushed(&output, target) {
            Ok(()) => "saved",
            Err(Failure::Conflict) => "conflict",
            Err(Failure::Uncertain) => "uncertain",
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(actual, expected, "{report}");
    }
}

#[tokio::test]
async fn cancelled_shallow_fetch_recovers_and_restart_removes_only_managed_locks() {
    let mut fixture = Fixture::new();
    let index = fixture.root.join("fixture-index");
    let mut bytes = vec![0u8; 256 * 1024];
    getrandom::fill(&mut bytes).unwrap();
    let blob = local_git(
        &fixture.remote,
        &index,
        &["hash-object", "-w", "--stdin"],
        &bytes,
    );
    local_git(
        &fixture.remote,
        &index,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("100644,{blob},fixture.bin"),
        ],
        &[],
    );
    let tree = fixture.git(&["write-tree"]);
    let parent = fixture.git(&["rev-parse", "main"]);
    let commit = local_git(
        &fixture.remote,
        &index,
        &["commit-tree", &tree, "-p", &parent, "-F", "-"],
        b"Slower local pack fixture\n",
    );
    local_git(
        &fixture.remote,
        &index,
        &["update-ref", "refs/heads/main", &commit],
        &[],
    );
    let wrapper = fixture.root.join("slow-ssh.py");
    fs::write(&wrapper, format!(
        "import os, subprocess, sys, time\np = subprocess.Popen(['/usr/bin/git', 'upload-pack', {}], stdin=sys.stdin.buffer, stdout=subprocess.PIPE)\nwhile True:\n    chunk = os.read(p.stdout.fileno(), 32)\n    if not chunk: break\n    os.write(1, chunk)\n    time.sleep(0.003)\nsys.exit(p.wait())\n",
        serde_json::to_string(fixture.remote.to_str().unwrap()).unwrap(),
    )).unwrap();
    let Storage::GitSsh(backend) = &mut fixture.docs.storage else {
        unreachable!()
    };
    backend.remote = "ssh://git@github.com/fixture.git".into();
    backend.local_transport = false;
    backend.ssh = format!(
        "/usr/bin/python3 {}",
        shell_quote(wrapper.to_str().unwrap())
    );
    let shallow_lock = backend.directory.join("shallow.lock");
    {
        let read = fixture.docs.document("en", "start-here");
        tokio::pin!(read);
        tokio::select! {
            _ = &mut read => panic!("fetch finished before the cancellation fixture acquired its real lock"),
            _ = async {
                tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    while !shallow_lock.exists() { tokio::time::sleep(std::time::Duration::from_millis(2)).await; }
                }).await.expect("the real shallow fetch acquires shallow.lock");
            } => {}
        }
        // Dropping the request here exercises the process guard's reaper, not
        // just the explicit timeout branch. The next read must wait for it.
    }
    let Storage::GitSsh(backend) = &mut fixture.docs.storage else {
        unreachable!()
    };
    backend.remote = fixture.remote.to_str().unwrap().into();
    backend.local_transport = true;
    assert_eq!(
        fixture
            .docs
            .document("en", "start-here")
            .await
            .unwrap()
            .markdown,
        "# First\n"
    );
    assert!(!shallow_lock.exists());

    let mut config = fixture.docs.config.clone();
    config.cache_dir = Some(fixture.root.join("restart-cache"));
    let cache = Repository::open(&config).unwrap();
    private_directory(&cache.directory.join("refs/meter-docs")).unwrap();
    for name in [
        "shallow.lock",
        "refs/meter-docs/head.lock",
        "packed-refs.lock",
    ] {
        fs::write(cache.directory.join(name), "stale").unwrap();
    }
    let directory = cache.directory.clone();
    drop(cache);
    let cache = Repository::open(&config).unwrap();
    for name in [
        "shallow.lock",
        "refs/meter-docs/head.lock",
        "packed-refs.lock",
    ] {
        assert!(!directory.join(name).exists());
    }
    let outside = fixture.root.join("keep-this-file");
    fs::write(&outside, "keep").unwrap();
    std::os::unix::fs::symlink(&outside, directory.join("shallow.lock")).unwrap();
    drop(cache);
    assert!(
        Repository::open(&config).is_err(),
        "startup must reject a symlink instead of deleting its target"
    );
    assert_eq!(fs::read_to_string(&outside).unwrap(), "keep");
    fs::remove_file(directory.join("shallow.lock")).unwrap();
    fs::create_dir(directory.join("shallow.lock")).unwrap();
    assert!(
        Repository::open(&config).is_err(),
        "startup must not recursively remove a directory named like a lock"
    );
}
