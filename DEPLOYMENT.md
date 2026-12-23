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

目标系统应为 Linux x86-64，并具备 Bash、OpenSSH/SFTP、curl、systemd 与 `flock`；文档 `git_ssh` 后端还要求 `/usr/bin/git` 与 `/usr/bin/ssh` 存在且可执行，启动时会检查。部署账号需要能够写入预先建立的 `DEPLOY_PATH`。配置、密钥、数据库、账户记录和其他运行状态放在独立目录，沿用现有服务配置，不放入部署账号可写的二进制目录。

现有 systemd 单元的 `ExecStart` 应指向 `DEPLOY_PATH/meter`，并带实际配置文件路径，例如：

```ini
ExecStart=/opt/meter/meter /etc/meter/config.toml
```

CI 使用专用 SSH 部署密钥。建议部署账号只写二进制目录，并仅获准无交互执行该服务的 `sudo systemctl restart`；`systemctl is-active` 用于健康验收。确认 systemd 的运行用户及数据目录权限。服务若以 root 运行，可替换其二进制并重启的账号也能执行 root 代码。部署脚本不覆盖生产配置或数据库；发布前仍需确认新程序的启动行为是否涉及数据迁移。

工作流也支持从 Actions 页面手动运行；选择 `main` 即可。重试失败的部署作业会沿用已通过构建的制品。每个环境的部署串行执行。

## 配置可编辑文档

把 `deploy/docs.example.toml` 中的 `[docs]` 段合并到每个实例的实际配置文件。本例让两站共用 `LIghtJUNction/meter` 仓库的 `main` 分支和 `docs` 目录；仓库、分支和文档根目录仍由配置决定。文档按语言保存，例如 `docs/zh-CN/getting-started.md` 和 `docs/en/getting-started.md`。

`/docs` 与 `/ssmcp/docs` 提供相同能力，并根据入口生成对应前缀的链接。将所用入口及其子路径转发到对应的 Meter 实例。普通访客可以阅读；已登录用户可以编辑和新增 Markdown 文档。两种后端均只接受配置文档根目录内的 `<locale>/<slug>.md`，沿用登录和提交来源校验。点击“提交到 GitHub”才会直接提交到配置分支，并在提交说明中记录登录账号。

### Git SSH 后端

显式设置 `backend = "git_ssh"`，为每个实例配置该仓库的独立 GitHub deploy key，并启用 **Allow write access**。它只授权一个仓库；文档目录和文件类型的限制由 Meter 检查。该模式不需要个人 PAT，也不使用网页登录的 OAuth 凭据。

独立站配置示例：

```toml
[docs]
backend = "git_ssh"
repository = "LIghtJUNction/meter"
branch = "main"
content_root = "docs"
ssh_key_file = "/etc/meter/docs_ed25519"
known_hosts_file = "/etc/meter/docs_known_hosts"
cache_dir = "/var/cache/meter-docs"
default_locale = "zh-CN"
locales = ["zh-CN", "en"]
```

API 站保留上述仓库、分支和文档目录，将三个本地路径替换为：

| 配置项 | API 站路径 |
| --- | --- |
| `ssh_key_file` | `/etc/lmm-ssmcp-relay/docs_ed25519` |
| `known_hosts_file` | `/etc/lmm-ssmcp-relay/docs_known_hosts` |
| `cache_dir` | `/var/cache/lmm-ssmcp-meter-docs` |

先按实际 systemd 运行用户准备目录和文件；这些示例路径可以调整。三个路径必须为绝对路径，不含 `..`、符号链接、控制字符或 SSH 展开、引用字符（`%`、`$`、双引号、反斜杠）；建议采用示例中的普通路径。私钥与 `known_hosts` 必须是已存在、非空且服务可读的普通文件；私钥由服务用户或 root 持有，权限仅限所有者，例如 `0400` 或 `0600`。`known_hosts` 不得允许组或其他用户写入。

`known_hosts_file` 保存经核对的 `github.com` 主机公钥。Meter 固定连接 `github.com`，严格校验主机密钥，不使用 SSH agent 或个人全局 Git 配置。密钥缺失、主机密钥不匹配和远端拒绝写入都会报错，不会自动放宽校验。

`cache_dir` 由运行 Meter 的用户持有，权限为 `0700`，每个实例独占。可预先创建；若由服务创建，父目录必须已存在且允许创建。缓存内部使用 `repo.git` 裸仓库和临时索引，不检出网站源码；进程锁阻止两个实例同时使用同一缓存。缓存与生产数据库、配置及部署目录分开。

两类 SSH 密钥用途不同，不要复用：

| 用途 | 私钥位置 | 授权目标 |
| --- | --- | --- |
| GitHub Actions 部署 Meter | 各 Environment 的 `DEPLOY_SSH_KEY` | 服务器上的部署账号 |
| Meter 提交网页文档 | 各实例的 `ssh_key_file` | `LIghtJUNction/meter` 的可写 deploy key |

CI 的 `DEPLOY_KNOWN_HOSTS` 校验部署服务器；文档的 `known_hosts_file` 校验 GitHub。两者也不能混用。

### 兼容 GitHub REST 后端

原有 `token_env` 配置继续有效；省略 `backend` 时仍使用 `github_rest`。切换为 REST 时，保留仓库、分支、目录和语言设置，删除 `ssh_key_file`、`known_hosts_file`、`cache_dir`，在 `[docs]` 中使用：

```toml
backend = "github_rest"
token_env = "SSMCP_DOCS_GITHUB_TOKEN"
```

该环境变量引用独立的 GitHub 凭据，仅授予选定文档仓库 **Contents: read and write** 权限。把凭据值放入服务受保护的环境文件，由 systemd `EnvironmentFile` 加载。反向切换为 `git_ssh` 时必须删除 `token_env`，不能留空代替删除；两套凭据字段互斥，混用会导致启动报错。

### 提交与失败处理

两种后端都用编辑时的原始 blob SHA 防止覆盖他人的修改。Git SSH 后端在提交前获取最新分支，校验文档 SHA，并执行普通 fast-forward push；远端发生并发更新时拒绝本次提交，不强推。提交说明记录服务确认的登录账号，推送认证仍使用配置的服务凭据。Git SSH 提交的作者和提交者固定为 `Meter Docs <docs@ssmcp.invalid>`，实际编辑账号记录在说明中。

版本冲突时页面保留草稿。网络中断或超时导致提交结果不确定时，先到仓库核对是否已有该提交，再决定是否重试；服务不自动重放提交。目标分支必须允许配置凭据直接提交，Meter 不绕过仓库的分支规则。

文档使用同一源码仓库的 `main` 分支时，网页提交也会触发本工作流。使用独立文档仓库时，页面读取该仓库的新内容。两站可以共享文档仓库，但不共享本地 Git 缓存。

未配置 `[docs]` 时，文档入口返回 HTTP 503 并显示配置提示。配置字段无效、REST 凭据环境变量缺失，或 Git SSH 文件及缓存检查失败时，服务启动报错；远端读取、推送失败会在页面报告，不显示虚假的提交成功。

GitHub REST 提交字段、权限与冲突语义见 [Repository contents API](https://docs.github.com/en/rest/repos/contents#create-or-update-file-contents)。

## 首次验收

以下是接通后的验收步骤，不代表已完成线上验证：

1. 确认源码仓库 `main` 已包含工作流、脚本、`Cargo.lock` 和文档，检查构建及 `ssmcp`、`lmm_api` 两个 Environment 的部署结果与安装版本。两站分别检查 `/healthz` 和首页文档链接。
2. 使用测试文档检查匿名阅读、中文与英文页面、登录后的编辑与新增。每次显式提交后，到 `LIghtJUNction/meter` 的 `main` 分支核对 `docs/<locale>/<slug>.md`、提交 SHA 和说明中的账号，再检查另一站是否能读到更新。
3. 同一文档打开两个编辑页面；第一份提交后，第二份以旧 SHA 提交应提示冲突并保留草稿。未登录及跨站提交应被拒绝，配置文档目录之外的路径不可提交。
4. 确认部署和文档写入均未替换生产配置或数据库；文档凭据与缓存未写入 Git 仓库或 Actions 制品。使用测试文档完成验收，避免改动正式内容。

## 云端 AGENTS.md 与技能

登录后从账户页或挂载资源页进入「云端上下文」。独立站入口为 `/account/context`，托管站入口为 `/ssmcp/oauth/context`。反向代理应保留原始 Host 并转发对应前缀。仅允许接收端在回环地址访问 `/internal/access` 与 `/internal/reserve`。

| 作用范围 | MCP 必读文件 | 技能目录 | 编辑者 |
| --- | --- | --- | --- |
| 本站 | `/AGENTS.md` | `/_skills` | 本站管理员 |
| 当前账号 | `/_users/me/AGENTS.md` | `/_users/me/_skills` | 登录用户本人 |
| 当前账号的设备 | `/_hosts/light/AGENTS.md` | `/_hosts/light/_skills` | 登录用户本人 |

`me` 固定指代登录账号。把 `light` 换成设备名。网页可预填离线设备，MCP 需要设备在线才可读取它的上下文。相同设备名在不同账号下各自保存。Markdown 只描述任务，读写和执行权限仍由中继和发布端控制。服务器规则可公开，任何层级都不应写入密钥。

打开目标层的规则文件，选择「在这一层添加技能」，输入名称并保存。技能名最多 64 个 ASCII 字符，以字母、数字或下划线开头，后续可含点号和连字符。每个账号最多配置 64 台设备，每层最多存放 64 个技能。单个文件上限 64 KiB。系统按文件原子替换，提交旧版本时返回 409 并保留草稿。移除个人或设备规则会恢复空内容。MCP 可以列目录、查看元数据和读取内容，普通工具调用无法修改这些规则。

Meter 默认在 `state_dir/AGENTS.md` 保存服务器规则，首次读取时兼容原 `state_dir/SKILLS.md`。显式文件位置优先用 `SSMCP_AGENTS_FILE`，兼容 `SSMCP_SKILLS_FILE`。默认内容优先用 `SSMCP_AGENTS_DEFAULT`，兼容 `SSMCP_SKILLS_DEFAULT`。都未配置时使用内置简短说明。已启用原站点指南的部署继续支持 `/SKILLS.md`、`/account/admin/skills` 和 `/ssmcp/docs/_/skills`。旧的 `SSMCP_SKILLS_OIDC_ADMINS` 只授予服务器文档编辑权。

私有资料在 `state_dir/contexts/users/<账号标识>/` 下，设备层再加 `hosts/<设备名>/`，技能保存在对应层的 `skills/<名称>/SKILL.md`。服务器技能保存在 `state_dir/contexts/server/skills/`。目录由 Meter 创建为 0700，私有文件为 0600。备份应和账户数据一起保护。使用旧版接收端过渡时，只共享服务器指南文件，避免让接收端直接访问用户目录。

## 实例设置与管理

独立站通过 `admin_github_ids` 指定 GitHub 数字 ID，后台为 `/account/admin`。使用本站 OIDC 和 profile handles 的托管站，通过顶层 `admin_oidc` 指定发行者与稳定的 subject，后台为 `/ssmcp/oauth/admin`。登录名和显示名不会授予权限。各实例分别配置，未配置的管理员列表默认为空。

```toml
billing_mode = "free"
admin_github_ids = [123456]
# 托管站示例，须与已配置的 OIDC 发行者完全一致
# admin_oidc = [{ issuer = "https://accounts.example.com", subject = "user-123" }]
```

将示例值换成本实例的身份信息。启动时读取 `billing_mode`，省略时按原有供应商配置推断，默认使用月配额。

| 模式 | 供应商设置 | 流量行为 |
| --- | --- | --- |
| `free` | 关闭 commerce，移除 lmm_wallet | 不写流量流水，不扣余额，登录和访问控制继续生效 |
| `quota` | 关闭 commerce，移除 lmm_wallet | 使用月配额，默认 1 GB |
| `prepaid` | 启用 commerce | 使用月配额和已购流量 |
| `wallet` | 配置 lmm_wallet，关闭 commerce | 按使用量向钱包结算 |

配置冲突会终止启动。切换模式前先处理未结算订单并保留原有账本。恢复配额后，历史用量继续生效。免费模式保留发布设备数量策略。

客户端用 `GET /oauth/relay/v1` 发现独立站能力，托管站使用 `GET /ssmcp/oauth/relay/v1`。响应包含 schema_version、runtime、resource、billing_mode、admin_path、context_path 与 capabilities。接口只读，访问管理页面仍须单独登录。

## 独立 SSMCP 站点邮箱登录（可选）

该功能只适用于独立 Meter 站点，启用前先在现有账号页面核实 GitHub/通行密钥登录。现有非管理员用户须使用 GitHub 或通行密钥登录，再验证并绑定邮箱。功能不会根据旧账号的邮箱推断身份，也不迁移现有授权、连接名、余额。默认仅支持已有账号邮箱绑定；独立注册须显式开启。更换或移除邮箱会使此前以这个邮箱登录的浏览器会话失效；既有 OAuth 访问令牌、刷新令牌和设备授权不会由此自动撤销，需要另外撤销。管理员继续使用原有登录方式。

1. 在 Sequenzy 选择专供验证码的已验证发送子域和发件地址。按该 Sender 页面给出的确切 DKIM、Return-Path 和 DMARC 记录在 DNS 中设置并验证，不替换根域的邮件记录；无需启用跟踪域。
2. 用仅具发送所需权限的服务密钥，以服务已管理的秘密环境渠道注入 `METER_SEQUENZY_API_KEY`。密钥不得写进 TOML、日志、源码、共享聊天或命令参数，不复用 Meter 会话密钥。
3. 仅在独立站点配置下列段落，把样例地址换成已验证的实际地址。托管的 LMM OIDC 站点不配置此段。

```toml
[email_auth]
api_key_env = "METER_SEQUENZY_API_KEY"
from_email = "login@auth.example.com"
# 仅在下面条件全部满足时启用：
# trusted_proxy = "127.0.0.1"
# allow_registration = false
# registration_daily_limit = 10
```
先更新支持独立 email 主体的 SSMCP receiver，再启用 `allow_registration = true`。仅支持不限制 GitHub 用户名单、无托管钱包的独立站。每次注册必须验证此前未绑定的邮箱；随机 `email-` 主体及独立连接名不关联或迁移现有 GitHub 身份，也不会默认提升权限或授予超额额度。每个地址每小时最多 1 封、24 小时最多 2 封，站点独立注册发送上限 `registration_daily_limit` 可设 1–10 封/24小时；不侵占已有邮箱登录/绑定预算。关闭注册入口不影响现有邮箱账号登录；请保留邮箱登录服务及密钥，邮箱独立账号目前只以已验证邮箱登录，不能移除绑定。若已创建新身份，不能回滚到不认识该身份和注册预算记录的旧版；需以兼容版本进行回滚。

直连模式以实际 TCP 客户端地址计限，忽略外部转发标头。反向代理模式必须把 Meter TCP 监听限制在受信任的环回接口，确保同主机其他进程也受信任，仅允许此代理访问；在所有可能访问邮箱路由的 Nginx 代理 location 覆盖标头 `proxy_set_header X-Meter-Client-IP $remote_addr;`，不得直接传入公网客户端提供的值。然后在上面的配置填代理精确的环回地址；错误配置、缺失或重复标头会拒绝验证码请求。发送与校验须使用同一来自代理或 TCP 的网络地址（IPv6 使用 /64）。

Meter 以固定 HTTPS API 请求发送验证码，不启用打开、点击或回复跟踪。验证码五分钟有效、一次性，累计五次错误后失效；待验证验证码不会被重复请求替换，重启后验证码失效。发送配额以已受理的发送尝试计入（含投递失败）：邮箱登录每个地址每小时最多 3 次、24 小时最多 6 次，站点 24 小时最多 60 次；认证后绑定分别为 2、4、15 次。配额独立、写入服务私有状态并跨重启保留；配额状态不含原始邮箱、验证码或 IP，持久化异常时停止新发信。第三方工作区若共享额度，应另外核对它的实际余量。不要把收信日志中的验证码作为测试凭据。可先在隔离服务上运行离线测试，再由获准的自有收件箱完成一次真实发送、绑定、退出、邮箱登录及移除验证。删除此配置段后重启会禁用邮箱登录（独立邮箱账号会无法登录），不会删除账户数据；仅暂停新注册请关闭 allow_registration。 对独立邮箱账号执行封禁或删除后，原有网页会话和新的 OAuth 授权/刷新均会失效；已签发的离线验证访问令牌最长仍可存活 1 小时。不同站点必须使用独立的会话及 receiver 签名密钥，避免跨站身份或令牌复用。
