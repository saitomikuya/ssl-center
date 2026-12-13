# ssl-center

面向个人、Homelab 与中小规模服务器集群（1~20 台）的轻量级 **ACME SSL 证书签发、纯推送自动化部署与 Caddy Docker 在线运维中心**。

[![CI & Multi-Arch Release](https://github.com/saitomikuya/ssl-center/actions/workflows/ci-release.yml/badge.svg)](https://github.com/saitomikuya/ssl-center/actions/workflows/ci-release.yml)
[![Docker Hub](https://img.shields.io/docker/v/saitomikuya/ssl-center?label=Docker%20Hub&logo=docker)](https://hub.docker.com/r/saitomikuya/ssl-center)
[![GHCR](https://img.shields.io/badge/GHCR-ghcr.io%2Fsaitomikuya%2Fssl--center-blue?logo=github)](https://github.com/saitomikuya/ssl-center/pkgs/container/ssl-center)
[![Go Version](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

---

## 核心特性

### 1. 单二进制嵌入式部署与双架构镜像
- **零外部依赖运行**：Go 1.26 单二进制内嵌 Vue 3 + TypeScript 前端产物与纯 Go SQLite（WAL 模式，零 CGO），单容器即可运行。
- **双架构支持**：同时提供 `linux/amd64` 与 `linux/arm64` 多架构 Docker 镜像（Docker Hub 与 GHCR），内置 `docker-cli` 与健康检查。

### 2. 多 CA 与多账号 DNS 管理
- **多 CA 支持**：
  - **Let's Encrypt**：支持生产与 Staging 环境，填邮箱即可注册（免 EAB 开箱即用）。
  - **Google Trust Services (GTS)**：支持 EAB（`keyId` + `b64MacKey`）首次注册（参见 [GTS EAB 获取教程](docs/GTS_EAB_GUIDE.md)），注册后立即销毁一次性 EAB 凭据不入库；支持已有 `acme.key` 在线校验导入与导出备份。
- **多账号 DNS-01 鉴权**：
  - 支持 **Cloudflare**（API Token）与 **华为云 DNS**（AK / SK，支持国内版 / 国际版自动匹配 Region 或自定义）多账号命名管理，支持「测试凭据」连通性校验与可见 Zone 拉取。
  - 添加证书时按最长后缀自动匹配对应 Zone（支持手动覆写），写入 `_acme-challenge` TXT 后等待权威/递归传播并在完成后精确清理，Zone 级互斥锁保护同根域与泛域名并发签发。

### 3. 状态驱动自动续期与 6 阶段实时观测
- 新证书默认继承全局提前天数，可按证书单独设置。已有设置保持不变。每日巡检默认在服务时区 03:00 运行，按剩余有效期决定是否下单。证书详情会显示生效来源、下一次巡检、预计下单时间及高频签发提醒。
- 支持按需查询 CA 建议续期窗口（ARI）。仅在点击查询时向对应 CA 读取建议，未提供窗口或网络异常时仍按本地策略执行。支持 `EC256`、`EC384` 和 `RSA2048`。
- 自动签发失败后按 15 分钟、1 小时、6 小时退避重试。订单结果不明确时暂停自动下单并提示核对。日志通过 SSE 推送，断线按字节位置补齐，完整记录可单独下载。

### 4. 纯推送部署引擎与 TLS 指纹校验
- 支持 SSH/SFTP 与本机目录推送，模板包括 `caddy_docker`、`local_dir` 和 `custom_ssh`。新部署默认目录带证书 ID。证书链、私钥和签发者文件的目标路径在同一主机上不能重复。
- 推送前核对证书指纹与私钥匹配，整套暂存、逐文件替换并复核。固定路径的多文件替换存在短暂窗口，故障时优先恢复旧件。无法恢复时会阻止后续推送，管理员可在目标上核对并恢复。
- 支持 Caddy Docker 强制重载与 Admin API 配置重载。只有启用校验且实际 TLS 叶证书指纹匹配当前版本的目标计入已验证数量。

### 5. 远程 Caddyfile 在线工作台
- **在线编辑与冲突防护**：集成 CodeMirror 6 编辑器、一键插入已部署证书 `tls` 片段、`409` 外部修改冲突 Diff 提示、`caddy fmt` 格式化与 `caddy validate` 预校验阻断。
- **安全写入与自动回滚**：通过 `docker inspect` 自动探测目录挂载（原子替换）或单文件 bind mount（容器 `/tmp` 预校验 + 原位覆写保留宿主机 inode）；重载失败会尝试恢复旧文件并重新加载，界面分别显示恢复与加载结果。支持对比历史快照和查看容器日志。

### 6. 安全架构、Webhook 告警与一键备份恢复
- 使用 `<DATA_DIR>/master.key` 加密数据库中的 CA、DNS、SSH 凭据、Webhook 地址、配置快照和部署恢复记录。签发后的 PEM 文件仍需由管理员保护。导出私钥、证书包和备份均带有审计记录。
- 支持 5 类 Webhook 事件。后台投递、告警和存储用量可在系统设置中查看。
- 完整备份支持口令加密的 `.tar.gz.age` 和旧版 `.tar.gz`。备份包含解密所需的主密钥，建议使用独立强口令加密并离线保存。

---

## 系统架构

```mermaid
flowchart LR
    Admin["管理员浏览器"] -->|"HTTPS / SSE"| Proxy["反向代理 (Caddy / Nginx)"]
    Proxy --> Panel["ssl-center 服务 (Go + Vue 3 SPA)"]
    Panel <--> DB[("SQLite WAL (app.db) + master.key")]
    Panel -->|"DNS-01 (Cloudflare / 华为云)"| CA["ACME CA (Let's Encrypt / GTS)"]
    Panel -->|"SSH / SFTP + docker exec"| RemoteHost["远程主机 (Caddy Docker)"]
    Panel -->|"Local 目录 / docker.sock"| LocalHost["本机 Caddy 容器"]
    Panel -.->|"HMAC-SHA256 JSON"| Webhook["Webhook 告警接收端"]
```

---

## 快速部署

### 一、使用 Docker Compose（推荐）

使用仓库的 [docker-compose.yml](docker-compose.yml)。默认仅监听宿主机回环地址，使用 SSH 管理远端主机不需挂载 Docker Socket。已有实例升级前先看[升级与回退](docs/OPERATIONS.md)。

```bash
docker compose pull
docker compose up -d
docker compose logs ssl-center | grep "Initial admin password"
curl -fsS http://127.0.0.1:8080/api/v1/ready
```

首次启动时请在本机查看初始密码并及时修改。`/api/v1/health` 用于存活检查，`/api/v1/ready` 用于检查实例是否可提供服务，维护中返回 503。

### 二、使用 Docker CLI

```bash
docker run -d \
  --name ssl-center \
  --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -e TZ=Asia/Shanghai \
  -v "$(pwd)/data:/data" \
  saitomikuya/ssl-center:latest

docker logs ssl-center | grep "Initial admin password"
```

### 三、反向代理配置示例

只通过 HTTPS 使用时建议设置 `COOKIE_SECURE=true`。需要记录访客 IP 时启用 `TRUST_PROXY=true`，再用 `TRUSTED_PROXY_CIDRS` 指定服务实际看到的代理源地址。示例假设代理直接运行在同一台宿主机上。容器网络的方案见[独立网络示例](docs/OPERATIONS.md#独立网络示例)。

**Caddy**

```caddyfile
ssl.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

**Nginx**

以下片段需补齐站点证书配置。请根据备份大小调整代理上传限制。

```nginx
server {
    listen 443 ssl http2;
    server_name ssl.example.com;
    client_max_body_size 514m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_buffering off;
        proxy_read_timeout 300s;
    }
}
```

---

## 首次部署测试流程（Quickstart）

1. **登录与改密**：本机访问 `http://127.0.0.1:8080`，远程访问请使用已配置的 HTTPS 域名或 SSH 端口转发，使用容器日志输出的初始密码（或 `INIT_PASSWORD`）登录，按提示修改为强密码。
2. **添加 CA 与 DNS 凭据**：进入「凭据管理」添加 Let's Encrypt（推荐先用 Staging 测试）或 GTS 账户，再添加 Cloudflare / 华为云 DNS 凭据并点击「测试凭据」确认可见 Zone 列表。
3. **添加主机与 Caddy 档案**：进入「主机管理」添加目标 SSH 主机（或配置内置 `Local` 主机），填写 Caddy 容器名、宿主机配置路径与容器内挂载路径，点击测试连接验证 SSH/Docker 连通性。
4. **签发证书**：进入「证书管理」新建证书（主域名 + 可选 SAN + 密钥算法），点击「立即签发」即可在抽屉中通过 SSE 实时观察 6 阶段执行日志。
5. **配置部署并校验生效**：为证书添加部署任务（选择主机、证书目录与重载方式），执行推送后可查看远端回显与 TLS 握手指纹校验结果。
6. **在线管理 Caddyfile**：在主机面板打开 Caddy 工作台，拉取现网 `Caddyfile`、一键插入证书 `tls` 片段、运行预校验并热重载，同时保留版本快照支持对比回滚。

---

## 环境变量说明

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `DATA_DIR` | `/data` | 数据根目录（存放 `master.key`、`app.db`、`certs/`、`tmp/`） |
| `LISTEN_ADDR` | `:8080` | HTTP 监听地址（未设置时回退读取 `PORT`） |
| `INIT_PASSWORD` | 空 | 首次初始化管理员密码；留空则自动生成 16 位随机密码并输出至 stdout，首次登录强制改密 |
| `INIT_FORCE_CHANGE` | `false` | 当设置 `INIT_PASSWORD` 时，是否仍要求首次登录强制改密 |
| `COOKIE_SECURE` | `auto` | Session Cookie `Secure` 策略：`auto` / `true` / `false` |
| `TRUST_PROXY` | `false` | 是否信任反代 `X-Forwarded-For` / `X-Real-IP` 解析客户端 IP |
| `TRUSTED_PROXY_CIDRS` | 空 | 限制可传递客户端 IP 和协议的直连代理，逗号分隔，如 `172.24.0.2/32`。留空保留原有行为 |
| `LOG_LEVEL` | `info` | 日志级别：`debug` / `info` / `warn` / `error` |
| `TZ` | `Asia/Shanghai` | 时区（用于每日定时巡检时间 `inspect_time` 计算） |

---

## Webhook 告警事件

支持自定义 Header 与 HMAC-SHA256 签名。后台队列对网络错误、429 和 5xx 最多尝试 3 次。接收端应按事件 ID 去重。手动测试可直接检查当前端点。恢复备份后，旧队列不会自动重发。

| 事件名 | 触发时机 | 默认启用 |
| --- | --- | --- |
| `cert.issue_failed` | 证书签发或续期重试耗尽失败 | 是 |
| `cert.expiring_soon` | 巡检发现证书临近过期且尚未恢复 | 是 |
| `deploy.failed` | 证书推送、重载或 TLS 校验失败 | 是 |
| `caddy.reload_failed` | Caddy 工作台发布重载失败 | 是 |
| `cert.deployed` | 文件推送完成，需结合事件中的 TLS 校验结果判断是否生效 | 否（按需勾选） |

---

## 生产运维提示

1. **DNS 凭据最小权限**：
   - Cloudflare 建议使用仅授予目标域名 `Zone:DNS:Edit` 与 `Zone:Zone:Read` 权限的 API Token。
   - 华为云 DNS 请使用具备 DNS 解析管理权限的 IAM AK/SK，直接选择国内版（自动使用 `cn-north-4`）或国际版（自动使用 `ap-southeast-1`），亦支持按需自定义 Region。
2. **SSH Host Key（TOFU 策略）**：
   - 新建 SSH 主机默认启用 `tofu`（首次信任并锁定公钥指纹）。若目标服务器重装导致指纹变化，系统会主动拦截告警，确认安全后可在主机面板点击「重置指纹」重新信任。
3. **Caddy `--force` 与挂载探测**：
   - 部署模板默认使用 `docker exec '<container>' caddy reload --config '<path>' --force`，确保仅更新证书文件而 `Caddyfile` 文本未变时也能强制加载新证书。
   - Caddy 管理面板会通过 `docker inspect` 自动识别配置挂载类型：目录挂载走同目录临时文件校验 + `PosixRename` 原子替换；单文件 bind mount 自动走容器 `/tmp` 预校验 + 原位覆写以保留宿主机文件 inode。
   - 若在 Docker 中运行 `ssl-center` 并使用内置 `Local` 主机模式管理同宿主机 Caddy 容器，由于 `Local` 模式是在 `ssl-center` 容器自身文件系统内直接读写路径，除 `/var/run/docker.sock` 外，还必须将宿主机实际的 `Caddyfile` 所在目录和证书目录按**相同路径（读写）**挂载进 `ssl-center` 容器，否则拉取配置会提示 `file does not exist`；若不希望挂载宿主机目录与 Docker Socket，也可新建 SSH 主机来管理本机。
4. **备份与恢复**请先阅读[操作手册](docs/OPERATIONS.md)。恢复会替换数据库、主密钥和证书文件并让原会话失效。恢复后请使用备份中的管理员密码重新登录，逐一核对外部主机地址和部署路径。

---

## 本地开发与源码构建

### 前置依赖
- Go 1.26+
- Node.js 22+ / npm

### 构建与测试

```bash
# 在同一次 make 中构建嵌入式前端、执行静态检查和竞态测试并编译
make vet test build

# 启动服务（开发时可指定临时 DATA_DIR 与端口）
DATA_DIR=./data LISTEN_ADDR=127.0.0.1:8080 ./bin/ssl-center
```

本地镜像可用 `make docker` 或 `make docker-buildx` 构建。`make release-test` 另需 Python 3、Docker 和 Chrome 或 Playwright Chromium，使用临时数据跑浏览器交互、镜像构建上下文、首次启动、加密备份与数据卷重启测试。

GitHub Actions 在原有 `go test -race` 步骤自动运行 `scripts` 下的发布前测试，随后构建并推送双架构镜像。发布后可按[发布核验步骤](docs/OPERATIONS.md#发布核验)核对提交和镜像。

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
