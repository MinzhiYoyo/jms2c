# 第三方声明

本文件记录随 jms2c 分发或由部署者可选使用的第三方数据、字体与 Go 依赖。发布二进制或镜像前必须核对本文件与根目录 `LICENSE`。

完整许可证文本位于 `packaging/third-party/`。这些文本按上游原文保留，不修改版权声明。

## DB-IP Lite Country（内置）

- 用途：离线 IP 国家归属；随二进制和镜像内置（`internal/geo/assets/dbip-country-lite.mmdb`），部署者可用 `data/geo/` 或 `geo.database` 外部文件覆盖。
- 版本：2026-11（DB-IP Lite Country，MMDB）。
- 大小：8,515,063 字节。
- SHA256：`145CE5DFB812D8DE28547E6289BB5C5F8B3DF2F1DEA21D324D5B575E0431311F`。
- 许可：Creative Commons Attribution 4.0 International（CC BY 4.0）。
- 署名：在 Web 的 Geo 设置与预览页面显示 `IP Geolocation by DB-IP`，链接 <https://db-ip.com>；分发二进制或镜像时必须保留本声明。
- 修改：应用只读取 MMDB，不修改数据；如分发转换后的数据，必须保留署名并说明修改。
- 来源：<https://db-ip.com/db/lite.php>
- 全文：`third-party/DB-IP-CC-BY-4.0.txt`。

## MaxMind GeoLite2 Country（可选，不随发行版分发）

- 用途：部署者自行下载的外部 MMDB，放在 `data/geo/`。
- 许可：受 MaxMind GeoLite2 EULA 约束；旧库需在 30 天内停用并删除。
- 署名：使用处显示 MaxMind 署名；不把数据库打包进发行版。
- 来源：<https://www.maxmind.com/en/geolite/eula>
- 说明：`third-party/MaxMind-GeoLite2-EULA.txt`。

## Great Vibes 字形（Logo 设计起点）

- 用途：Logo 连笔字标的设计参考；最终实现重绘为项目自有 SVG 路径。
- 许可：SIL Open Font License 1.1（OFL-1.1）。
- 要求：如保留字形路径或衍生字体，保留版权与许可声明；不单独售卖字体。
- 来源：<https://fonts.google.com/specimen/Great+Vibes>
- 全文：`third-party/GreatVibes-OFL-1.1.txt`。

## 本地 SVG 旗帜

- 用途：Web UI 国家旗帜，不依赖 emoji 字体或第三方 CDN。
- 许可：按引入的具体旗帜集保留 MIT/CC0 等许可证与 NOTICE；当前仓库未包含第三方旗帜文件，实现时补充来源。
- 要求：不从第三方 CDN 运行时加载。

## Go 依赖

### 直接引入与功能路径依赖

| 模块 | 版本 | 许可证 | 全文 |
| --- | --- | --- | --- |
| `github.com/prometheus/client_golang` | v1.25.0 | Apache-2.0 | `third-party/client_golang-Apache-2.0.txt` |
| `github.com/coreos/go-oidc/v3` | v3.21.0 | Apache-2.0 | `third-party/go-oidc-Apache-2.0.txt` |
| `golang.org/x/oauth2` | v0.38.0 | BSD-3-Clause | `third-party/golang-x-BSD-3-Clause.txt` |
| `github.com/minio/minio-go/v7` | v7.4.1 | Apache-2.0 | `third-party/minio-go-Apache-2.0.txt` |
| `github.com/go-jose/go-jose/v4` | v4.1.9 | Apache-2.0 | `third-party/go-jose-Apache-2.0.txt` |
| `modernc.org/sqlite` | v1.62.0 | BSD-3-Clause | `third-party/modernc-sqlite-BSD-3-Clause.txt` |
| `github.com/wneessen/go-mail` | v0.8.2 | MIT | `third-party/go-mail-MIT.txt` |
| `github.com/robfig/cron/v3` | v3.0.1 | MIT | `third-party/cron-MIT.txt` |
| `gopkg.in/yaml.v3` | v3.0.1 | MIT / Apache-2.0 | `third-party/yaml-v3-MIT-Apache.txt` |
| `github.com/oschwald/maxminddb-golang/v2` | v2.9.1 | ISC | `third-party/maxminddb-ISC.txt` |

说明：

- 表中版本与模块以当前 `go.mod`/`go.sum` 为准；依赖增加或移除时同步更新本表与全文目录。
- 其余间接依赖（`prometheus/client_model`、`prometheus/common`、`prometheus/procfs`、`klauspost/*`、`minio/crc64nvme`、`minio/md5-simd`、`golang.org/x/net`、`golang.org/x/sys`、`golang.org/x/text`、`google.golang.org/protobuf`、`modernc.org/libc` 等）的许可证以 `go.mod`/`go.sum` 和上游仓库为准；生成 SBOM 时应包含完整模块列表。
- Apache-2.0 模块要求保留 LICENSE 与 NOTICE；本目录中的 `*-Apache-2.0.txt` 已包含对应全文。
- `modernc.org/sqlite` 的第三方声明较长，额外保留为 `third-party/modernc-sqlite-LICENSE-3RD-PARTY.md`。
- 分发二进制或镜像时，必须随附本文件与 `third-party/` 目录。

### CGO 与构建兼容性

- 上述依赖均为纯 Go 实现；数据库使用 `modernc.org/sqlite`（纯 Go），因此项目可在 `CGO_ENABLED=0` 下构建和运行。
- 启用 CGO 不会改变这些依赖的许可证义务；交叉编译或容器镜像仍须携带本文件与相应 NOTICE/LICENSE。

### 安全影响

- `prometheus/client_golang`：指标端点默认关闭；开启后由 `metrics.allow_cidrs` 与回环限制访问，指标不包含邮箱、用户 ID、IP、token 等高基数或隐私标签。
- `coreos/go-oidc`、`golang.org/x/oauth2`、`go-jose`：处理远端 discovery、JWKS 与 JWT，必须使用 HTTPS、校验 issuer/state/nonce/PKCE，并及时跟进安全公告。OIDC 客户端密钥只从环境变量或 0600 文件读取，不写入配置、日志或数据库。
- `minio/minio-go`：处理 S3 凭证与对象传输。endpoint 默认必须为 HTTPS，凭证只在内存中使用；不得在配置、日志、审计或错误信息中输出 access key、secret key 或 session token。
- 任一依赖出现安全公告时，优先升级到同一大版本内的修复版本；跨大版本升级需重新评估 API 兼容性、许可证与 NOTICE。
