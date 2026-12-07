# 网站与文档部署

推送到 `main` 后，GitHub Actions 会测试并构建完整 Meter 网站，再分别部署到 `ssmcp` 和 `lmm_api` 两个 Environment。页面模板与 CSS 随 Rust 二进制发布；Markdown 文档从配置的 GitHub 仓库读取。

## 构建与发布

工作流使用触发本次运行的完整提交 SHA 检出源码，根据 `Cargo.toml` 的 `rust-version` 安装工具链，执行格式检查与测试，再构建 Linux x86-64 musl 二进制。提交 `Cargo.lock`，保证 `--locked` 构建能重现依赖选择。

两个部署作业下载同一份构建制品。每个作业使用自己的 SSH 目标、凭据、安装目录、systemd 服务与健康检查地址；一个环境失败时，另一个仍会继续。已经被新提交取代的 `main` 版本会跳过部署。

`scripts/sync-deploy.sh` 校验源码、制品和待部署提交一致，在安装目录内上传临时文件，原子替换 `meter` 二进制并记录 `REVISION`，随后重启服务。健康检查要求服务处于 active 状态，且指定地址返回 HTTP 200 和正文 `ok`。检查失败会使作业失败并保留当前安装现场，供排查后重新部署。

源码、配置样例和部署脚本提交到 Git；编译产物存放在 Actions 制品中。部署脚本仅更新安装目录中的二进制、版本记录和自己的临时文件。服务配置及状态目录由现有 systemd 服务继续使用。

## 配置两个 GitHub Environment

在源码仓库的 **Settings → Environments** 创建 `ssmcp` 与 `lmm_api`，为两者分别填写下表。部署分支设为 `main`。

| Environment variable | 含义 |
| --- | --- |
| `DEPLOY_SSH_TARGET` | SSH 目标，格式为 `user@hostname` 或 `user@IPv4` |
| `DEPLOY_SSH_PORT` | SSH 端口；留空使用 22 |
| `DEPLOY_PATH` | 绝对安装目录，如 `/opt/meter`；其中安装 `meter` 与 `REVISION` |
| `DEPLOY_SERVICE` | 已有 systemd 服务名称，必须以 `.service` 结尾 |
| `DEPLOY_HEALTH_URL` | 从目标服务器访问的健康检查地址，例如 `http://127.0.0.1:8080/healthz`；填写实际监听端口 |

| Environment secret | 含义 |
| --- | --- |
| `DEPLOY_SSH_KEY` | 对应部署账号的无交互 SSH 私钥 |
| `DEPLOY_KNOWN_HOSTS` | 已核对的目标 SSH 主机公钥，使用完整 `known_hosts` 行格式 |

非 22 端口的 `known_hosts` 条目使用 `[hostname]:port`。部署始终启用 `StrictHostKeyChecking=yes`；公钥缺失或不匹配会在上传前失败。私钥和主机密钥文件只写入本次 runner 的临时目录，退出时清理。

Environment 的变量与 secret 只供相应部署作业使用。GitHub 官方说明见 [Environments](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments)。

## 目标服务器条件

目标系统应为 Linux x86-64，并具备 Bash、OpenSSH/SFTP、curl、systemd 与 `flock`。部署账号需要能够写入 `DEPLOY_PATH`。目录应预先建立；配置文件、钱包、账户记录和其他服务状态放在既有配置指定的位置。

现有 systemd 单元的 `ExecStart` 应指向 `DEPLOY_PATH/meter`，并带实际配置文件路径，例如：

```ini
ExecStart=/opt/meter/meter /etc/meter/config.toml
```

SSH 使用 root 时直接重启指定服务。其他部署账号需要允许无交互执行 `sudo systemctl restart`，权限限定为实际的那个服务。`systemctl is-active` 用于健康验收。

工作流也支持从 Actions 页面手动运行；选择 `main` 即可。重试失败的部署作业会沿用已通过构建的制品。每个环境的部署串行执行。

## 配置可编辑文档

把 `deploy/docs.example.toml` 中的 `[docs]` 段合并到每个实例的实际配置文件。替换仓库名、分支与文档根目录；这三个值由配置决定。

```toml
[docs]
repository = "OWNER/REPOSITORY"
branch = "main"
content_root = "docs"
token_env = "SSMCP_DOCS_GITHUB_TOKEN"
default_locale = "zh-CN"
locales = ["zh-CN", "en"]
```

文档目录按语言组织。以上配置对应 `docs/zh-CN/getting-started.md` 和 `docs/en/getting-started.md`。仓库已包含两份入门文档，内容根目录变更时一并移动或复制到所配置的位置。

为文档模块配置独立的 GitHub 凭据，仅授予选定文档仓库的 **Contents: read and write** 权限。把凭据值放入服务现有的受保护环境文件，并让 systemd 通过 `EnvironmentFile` 加载；TOML 的 `token_env` 填写环境变量名称。该凭据用于文档读取与提交，网页登录继续使用现有会话机制。

`/docs` 与 `/ssmcp/docs` 提供相同能力，并根据入口生成对应前缀的链接。普通访客可以阅读；已登录用户可以编辑和新增 Markdown 文档。点击“提交到 GitHub”后，修改直接提交到配置的分支，并在提交说明中记录登录账号。已有文件带读取时的 blob SHA 更新；版本冲突时返回草稿，供用户核对后重新编辑。

当文档使用同一源码仓库的 `main` 分支时，网页提交也会触发本工作流。使用独立文档仓库时，页面直接读取该仓库的新内容。两个实例可以共享文档仓库，也可以配置各自的仓库与目录。

未配置 `[docs]` 时，文档入口返回 HTTP 503 并显示配置提示。配置段存在但字段无效或指定凭据环境变量缺失时，服务会在启动时报告错误。

GitHub API 的提交字段、权限与冲突语义见 [Repository contents API](https://docs.github.com/en/rest/repos/contents#create-or-update-file-contents)。

## 首次验收

确认源码仓库的 `main` 已包含工作流、脚本、`Cargo.lock` 和文档，再查看构建及两个 Environment 的部署结果。两个实例分别检查首页文档链接、匿名阅读、登录后的编辑与新增，以及 `/healthz`。

使用同一文档打开两个编辑页面。第一份提交后，第二份保留旧 SHA 的提交应提示冲突并保留草稿。未登录提交和跨站表单提交应被拒绝；这些检查应使用测试文档，避免改动正式内容。
