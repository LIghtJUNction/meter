# 三站更新与验收

Meter 的网站部署与 SSMCP 的接收端更新分别执行。网站仍按现有 main 工作流发布；[SSMCP 更新工作流](.github/workflows/ssmcp-update.yml)每 30 分钟检查一次正式版本，也支持从 Actions 手动运行。它依次处理已有的 ssmcp、lmm_api 两个 Environment，复用各自的 SSH 目标、主机公钥和部署密钥。工作流先固定正式版清单，再验收独立站。独立站成功后才更新 LMM API。站点程序也按相同顺序发布。

## 从开发机更新三站

在相邻的 `meter` 和 `ssmcp-worker` 主分支中使用同一套发布入口。先完成 Meter 网站发布和 SSMCP 正式版发布。开发机需具备已配置的 GitHub CLI、Worker 项目依赖、Rust Wasm 构建环境和 Wrangler 部署权限。

```sh
cd ~/Documents/GITHUB/meter
python3 -I scripts/update-relays.py
python3 -I scripts/update-relays.py --apply
```

第一条 Python 命令只核对正式版、站点身份及 Worker 健康状态。第二条检查两个仓库均为干净且已同步的 main，跟踪本次 GitHub Actions 运行和触发提交。两个 Linux 实例验收通过后，再执行 Worker 测试和部署，保留云端配置。最后复查三站的能力接口和 Worker 使用的 Rust 源码提交。Worker 将指定源码编译为 Wasm，因此它有自己的版本记录。定时任务只覆盖两个 Linux 实例。

任一步失败会停止后续操作。已经成功的站点保留本轮结果。Worker 验收失败后需检查该次部署，脚本不自动回退 Cloudflare 版本。

新版服务器 helper 通过标准输入接收固定清单的 SHA-256，安装前核对。旧版 helper 忽略标准输入，工作流会在更新前后复查清单和回执中的版本，并标注 legacy。只有按下文更新各站 root helper 后，服务器才能在安装前强制核对同一份清单。

正常调度下，新正式版在下一轮、即最长 30 分钟的检查间隔内被发现。GitHub Actions 的排队、调度延迟或服务不可用可能推迟实际执行，因此这个周期不是零延迟或严格 30 分钟的可用性承诺。需要立即更新时，在 main 手动运行工作流，并分别检查两个 job 的结果。

## 服务器上固定的更新入口

CI 固定执行以下命令。标准输入只提供清单摘要，下载位置、安装路径和服务名由服务器控制。

    sudo -n /usr/bin/python3 -I /usr/local/libexec/meter-ssmcp-update.py --apply

管理员把 [helper](scripts/meter-ssmcp-update.py) 安装到该路径，把配置保存到 /etc/meter-ssmcp-update.json。helper、配置、安装目录和它们的所有父目录必须由 root 持有，禁止组或其他用户写入，且不得包含符号链接。部署账号不能改这些文件；helper 的后续代码变更也由管理员审核后重新安装。

两个站点各有一份根配置，不能共用另一站的配置或业务状态。独立站示例：

    {
      "install_dir": "/usr/local/lib/ssmcp/live",
      "services": ["ssmcpd.service", "ssmcp.service"],
      "resource": "https://ssmcp.lmm.best/mcp"
    }

API 站示例：

    {
      "install_dir": "/usr/local/lib/ssmcp/live",
      "services": ["lmm-ssmcpd.service", "ssmcp.service"],
      "resource": "https://api.lmm.best/mcp"
    }

services 的顺序为接收端、发布客户端。目录中已有的 ssmcp 与 ssmcpd 必须是正式版本的普通文件，且两者版本一致。首次接入时，由管理员把现有两个 systemd 单元的程序路径切换到上述目录，保留各自的运行账号、原有参数、配置、环境文件和状态目录。可以先把现有 root 持有的程序硬链接到稳定目录，再修改 ExecStart 并 daemon-reload；相同 inode 与摘要的旧进程通过前置检查，无需为了切换路径先重启一次。helper 不覆盖单元，不读取业务数据库、账户状态、OAuth 密钥或 provider 信任文件。

最小 sudoers 授权使用部署账号的实际名字，不添加通配符。例如：

    meter-deploy ALL=(root) NOPASSWD: /usr/bin/python3 -I /usr/local/libexec/meter-ssmcp-update.py --apply

先用 visudo 校验规则。部署账号的这条权限仅执行固定的 root helper；它不能替换 helper，也不能选择更新目标。现有 Environment 的 DEPLOY_SSH_TARGET、DEPLOY_SSH_PORT、DEPLOY_SSH_KEY、DEPLOY_KNOWN_HOSTS 继续使用。工作流保持主机公钥校验，并与同一 Environment 的 Meter 网站部署共用串行锁，避免同时重启相关服务。

## 下载、安装与验收

helper 只读取 LIghtJUNction/ssmcp 官方仓库的 latest release。它接受稳定的 vMAJOR.MINOR.PATCH 标签，拒绝 paper 标签、draft、prerelease 和比当前版本更旧的版本。候选版本相同时，它校验现有程序与官方摘要一致，返回 up_to_date，不下载程序压缩包，也不重启服务。

下载和解析依次检查：

1. GitHub API 中的正式版本及精确制品地址；RELEASE-MANIFEST.json 本身的 GitHub SHA-256 digest。
2. manifest 的完整标记、仓库、tag、源提交及 Linux x86-64 构建身份；压缩包在 manifest 与 GitHub API 中的大小和 SHA-256 必须一致。
3. 压缩包不超过 64 MiB，展开数据不超过 128 MiB；拒绝路径穿越、符号链接、硬链接、设备文件、重复条目和特殊权限。只取出 ssmcp、ssmcpd，不安装归档中的服务单元或其他文件。
4. 两个程序各自的大小、SHA-256、x86-64 ELF 头和 --version 都必须匹配，再开始安装。

所有下载和验证都在旧进程继续运行时完成。helper 保留旧程序的打开文件描述符，把两个已验证的新程序分别原子替换到安装路径，再重启配置中的两个服务。验收要求服务 active、实际 /proc/PID/exe 与本实例安装目录中的程序属于同一文件（同 inode）且内容摘要等于新程序，以及 HTTPS 受保护资源元数据中的 resource 精确等于本站配置。

验收成功后，仅写入安装目录的 RELEASE.json，记录版本、源提交和制品摘要。整个过程不输出凭据。临时下载、解压文件和临时恢复文件在本次调用结束时删除，不保留历史版本目录或持久备份。

安装或健康检查失败时，helper 用仍然打开的旧文件描述符恢复原程序和版本记录，再重启并验收旧进程。成功恢复后，写入 root 持有的 FAILED-RELEASE.json，仅记录失败候选的 tag、源提交、压缩包摘要和时间。相同候选不会在每轮检查中反复下载、安装或重启；--check 返回 blocked_failed_release，--apply 返回失败。新的候选仍可更新，成功后清除旧标记。管理员检查原因后可删除这个标记以重试，不需要删除已安装版本的 RELEASE.json。标记写入失败会明确报告，已恢复的健康进程保持运行。回滚也失败会明确返回失败，需管理员恢复，不会报告成功。这个恢复机制适用于仍在运行的更新进程；断电或 SIGKILL 会关闭文件描述符，不能依赖它恢复历史版本。

## 检查与迁移边界

管理员可以先运行：

    /usr/bin/python3 -I /usr/local/libexec/meter-ssmcp-update.py --check

--check 输出当前版本、候选版本、服务状态与本实例 resource，不更改配置、程序、版本记录，也不重启服务。--apply 才会安装更高版本。helper 要求当前两个服务已经健康；已有故障或手工安装版本与记录不一致时，它返回失败，避免把更新当成未验证的修复。

更新保留现有账号、签名密钥、配置和状态目录，但接收端与发布客户端重启仍有短暂断连。发布连接会重新建立，MCP 客户端需要重新建立会话和上下文；未完成的临时文件传输需要重新创建传输票。已经发送的工具调用可能执行过，应先核实结果再重试。双实例顺序更新降低同时中断的范围，并不提供单实例零停机。

首次部署后，分别执行两站 --check 和一次手动工作流，核对各自的服务、程序摘要和 resource。不要用独立站成功代替 API 站验收。WAG 启用仍需各实例单独登记可信 issuer、密钥来源、租户与本地权限；升级程序不会自动信任外部平台。

## 离线验证

运行 python3 -I scripts/test-ssmcp-update.py 可执行完全离线的 release 和事务场景，使用模拟 HTTPS 响应及 systemd 状态，不连接真实服务器或执行假 ELF 文件。覆盖候选只读检查、相同版本不重启、降级拒绝、错误摘要、缺失 GitHub digest、非正式版本、危险归档、正常安装、错误实例元数据及失败后的文件和服务回滚。还覆盖同一失败候选不再重启、新候选解除阻止，以及失败标记写入失败时旧服务仍保持健康。

路径权限校验和关键中途失败也有独立检查。测试证明这些条件下的文件与状态行为；首次线上接入仍须验证实际 SSH、root 文件权限、CA、systemd 路径与两个站点的 HTTPS 路由。
