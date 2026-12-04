# jms2c

面向单个管理员的 JustMySocks 订阅转换与 Mihomo 配置分发服务。

当前版本：`v1.0.1`。

## 为什么

- **单管理员、小规模**：面向个人或小团队，不需要复杂的多租户、邀请和权限体系。
- **单二进制 + SQLite**：部署只需要一个可执行文件和一个数据目录，备份就是打包 `data/`。
- **公开源码**：使用者可以审计配置生成、直链鉴权和数据流向，也可以自行修改和部署。
- **可选能力明确**：S3、邮件、Geo 命名等能力按需开启，默认保持简单。

## 功能

- 唯一管理员由 `admin.email` 指定；首次启动生成一次性随机密码。
- 管理员创建普通用户并设置初始密码；账号只有 `active`、`disabled` 两种状态。
- 每个用户一条永久链接；下载时校验 token 对应账号状态。
- 上游任务支持 cron、管理页手动运行和 CLI `run --once`。
- 解析 SS、VMess、VLESS（含 Reality），生成 Mihomo/Clash Party 配置。
- 默认展开 ACL4SSR 规则，输出 `🚀 节点选择` 和 `♻️ 自动选择` 两个策略组。
- 支持本地存储和 S3 兼容对象存储；支持备份、恢复、邮件通知和关键事件审计。
- 支持 Geo 国旗命名、失败邮件列表和审计详情。

## 快速开始

### 1. 准备数据目录

```bash
mkdir -p data
cp config.yaml data/config.yaml
```

编辑 `data/config.yaml`，至少填写：

```yaml
admin:
  email: "admin@example.com"

server:
  listen: "127.0.0.1:8080"
  public_url: "http://127.0.0.1:8080"
  cookie_secure: false
  dev_insecure_cookies: true

data:
  dir: "data"
```

上游地址、SMTP 密码、S3 凭证等敏感信息只放在本地配置、环境变量或 0600 文件中，不要提交到仓库。

### 2. 源码构建

要求 Go 1.26.10+。

```bash
go build -trimpath -o jms2c .
./jms2c serve -config data/config.yaml -data-dir data
```

Windows：

```powershell
go build -trimpath -o jms2c.exe .
.\jms2c.exe serve -config data\config.yaml -data-dir data
```

首次启动会在控制台输出一次管理员初始密码。打开 `http://127.0.0.1:8080/login` 登录，然后立即修改密码。

### 3. Docker 构建

仓库只提供 Dockerfile，不提供 Docker Compose 部署文件：

```bash
docker build -t jms2c:v1.0.1 .
docker run -d --name jms2c \
  -p 8080:8080 \
  -v /path/to/jms2c/data:/app/data \
  --read-only --tmpfs /tmp \
  --cap-drop ALL --security-opt no-new-privileges:true \
  jms2c:v1.0.1
```

容器以 UID/GID `10001` 运行；宿主数据目录要允许该用户写入。生产环境建议只监听内网地址，由反向代理提供 HTTPS。

## 修改源码后重新部署

```bash
go build -trimpath -o jms2c .
docker build -t jms2c:v1.0.1 .
```

如果使用 systemd，替换二进制后重启服务；如果使用 Docker，重新构建并重建容器。升级前先备份 `data/` 和 `config.yaml`。

## 交叉编译与打包

Windows/PowerShell：

```powershell
powershell -File scripts/package.ps1 -Version v1.0.1 -OutputDir Release
```

Linux/macOS：

```bash
bash scripts/package.sh v1.0.1 Release
```

脚本会交叉编译：

- `windows/amd64`
- `linux/amd64`
- `linux/arm64`

每个包包含二进制、`README.md`、`LICENSE`、`config.yaml` 样例和 `packaging/` 第三方声明；同时生成 `SHA256SUMS.txt`。

## 部署

### systemd

```ini
[Unit]
Description=jms2c subscription converter
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=jms2c
Group=jms2c
WorkingDirectory=/opt/jms2c
ExecStart=/opt/jms2c/jms2c serve -config /opt/jms2c/data/config.yaml -data-dir /opt/jms2c/data
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/jms2c/data

[Install]
WantedBy=multi-user.target
```

### 反向代理

生产环境使用 HTTPS，`server.public_url` 填外部地址，`server.listen` 只监听 `127.0.0.1` 或内网地址。Nginx 示例：

```nginx
server {
    listen 443 ssl http2;
    server_name jms.example.com;

    ssl_certificate     /etc/letsencrypt/live/jms.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/jms.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

反向代理后必须配置 `server.trusted_proxies`，否则审计记录的是代理 IP。

### 数据、备份与升级

```text
data/
├── config.yaml
├── jms2c.db
├── jms2c.db-wal
├── jms2c.db-shm
├── link.key
├── artifacts/
├── audit-details/
├── cache/artifacts/
├── mail/
├── log/
├── rules/
└── geo/
```

备份：

```bash
./jms2c backup --out backup.zip -config data/config.yaml -data-dir data
```

升级：

1. 备份 `data/` 和 `config.yaml`。
2. 停止服务。
3. 替换二进制或镜像。
4. 按新版本配置示例调整 `config.yaml`。
5. 启动服务，等待数据库迁移完成。
6. 验证登录、直链下载、任务运行、审计和失败邮件。

回滚：恢复旧二进制或旧镜像；如果新版本执行了破坏性迁移，先用备份恢复数据。

## 配置

完整样例见 `config.yaml`。关键点：

- `admin.email`：唯一管理员邮箱。
- `server.listen` / `server.public_url`：监听地址与外部访问地址。
- `server.cookie_secure`：生产必须为 `true`。
- `server.trusted_proxies`：反向代理地址。
- `data.dir`：数据目录，容器内必须是 `/app/data`。
- `jobs[]`：上游任务、渲染器、cron 和规则入口。
- `storage.type`：`local`（默认）或 `s3`。
- `metrics`、`mail`、`geo` 等可选功能按需开启。

SMTP 密码只从环境变量或 `password_file` 读取；S3 凭证只从环境变量或 0600 文件读取。

## 安全

- 生产必须使用 HTTPS、`cookie_secure: true`、`dev_insecure_cookies: false`。
- 不要提交 `data/`、`link.key`、日志、`.eml` 或真实订阅地址。
- 直链等同于密码，泄露后立即重置 token。
- 管理员初始密码只输出一次；首次登录后立即修改。
- 备份归档包含数据库和 `link.key`，按密钥材料管理。

发现安全漏洞时，请不要在公开 issue 中贴敏感信息；通过仓库托管平台的 Security Advisories 私下联系维护者。

## 贡献

欢迎 Issue 和 PR：

1. Fork 仓库并从 `main` 建短分支。
2. 只改一个逻辑变更，保持提交信息清晰。
3. 提交前运行 `go build ./...` 和 `go vet ./...`。
4. 在 PR 中说明变更、验证方式和风险。

公开仓是代码主仓，PR 直接合并到 `main`。本仓库不包含 CI workflow，维护者在本地验证后合并。

## 第三方与许可证

- 项目许可证：MIT，见 `LICENSE`。
- 第三方声明与完整许可证文本：`packaging/THIRD-PARTY-NOTICES.md` 和 `packaging/third-party/`。
- 内置 DB-IP Lite 数据使用 CC BY 4.0；Web 的 Geo 设置与预览页面及 `packaging/THIRD-PARTY-NOTICES.md` 保留 `IP Geolocation by DB-IP` 署名。