# vless-audit

部署在单台 Linux VPS 上的流量审计服务。Rust 采集器通过 `AF_PACKET` 汇总本机发起的 IPv4 TCP 80/443 网页连接，从 TLS SNI 或 HTTP Host 提取域名，经公共后缀列表归并后写入 SQLite。Axum 提供本机仪表盘，查看流量趋势、域名排行和近期明细。

可选的入站端口配置会按采集网卡可见的 IPv4 对端记录上传、下载、完整 TCP 握手及最近活动。经过反代或 NAT 时，来源是实际可见的对端。负载字节数包含重传。可为来源 IP 配置本地 MaxMind 格式的国家库以显示地区分布。 [DB-IP Country Lite](https://db-ip.com/db/download/ip-to-country-lite) · [地图数据出处](https://github.com/nvkelso/natural-earth-vector/tree/v5.1.1/geojson)

## 构建

在 x86_64 Linux 或 Debian 13 WSL 中准备 Rust 工具链及 C 编译器。构建脚本使用锁定依赖，先运行 Rust 测试，再构建 x86_64 GNU 发布二进制并计算校验值。

```sh
bash deploy/build_linux.sh
```

二进制位于 `dist/vless-audit`，包含 SQLite 和 Web 静态资源。 [Rust 依赖](Cargo.toml)

## 安装与验证

将二进制以及 `deploy/` 中的服务文件和安装脚本传到目标 Linux VPS。以下命令在仓库目录或相同目录布局下运行：

```sh
sudo bash deploy/install.sh ./dist/vless-audit ./deploy/vless-audit.service
curl -fsS http://127.0.0.1:18080/healthz
curl -fsS http://127.0.0.1:18080/api/status
```

安装脚本注册并启动 systemd 服务。该服务使用独立的 `vless-audit` 用户和 `CAP_NET_RAW` 读取数据，默认仅监听 `127.0.0.1:18080`。远程访问可使用 SSH 端口转发，或使用 Cloudflare Tunnel 配合 Access 对仪表盘实施认证。项目的 HTTP 接口由部署侧控制访问。 [systemd 单元](deploy/vless-audit.service)

## 配置与数据

自定义配置写入 `/etc/vless-audit.env`，随后重启服务。如果调整监听地址，安装脚本的第三个参数也需传入该地址。

| 环境变量 | 默认值 | 用途 |
| --- | --- | --- |
| `VLESS_AUDIT_IFACE` | `eth0` | 抓包网卡 |
| `VLESS_AUDIT_LOCAL_IP` | 自动解析 | 可指定出站 IPv4 |
| `VLESS_AUDIT_LISTEN` | `127.0.0.1:18080` | Web 监听地址 |
| `VLESS_AUDIT_DB` | `/var/lib/vless-audit/audit.db` | SQLite WAL 数据库 |
| `VLESS_AUDIT_INBOUND_PORT` | 未设置 | 逗号分隔的直连入站 TCP 端口 |
| `VLESS_AUDIT_GEOIP_DB` | 未设置 | 本地 GeoIP 国家库路径 |
| `VLESS_AUDIT_INSTANCE_NAME` | 未设置 | 仪表盘实例名 |
| `VLESS_AUDIT_RECENT_HOURS` | `48` | 最近明细的保留小时数 |
| `VLESS_AUDIT_BUCKET_DAYS` | `90` | 5 分钟聚合数据的保留天数 |
| `VLESS_AUDIT_WEB_ONLY` | `false` | 仅运行 Web 服务，便于本地查看或测试 |

更多启动参数见 `vless-audit --help`。用 SQLite 备份工具备份数据库，或在停止服务后备份状态目录。更新可复用原数据库和系统配置。旧版本已有来源 IP 连接记录会保留，流量字节从支持该字段的版本开始累计。 [配置定义](src/config.rs) · [数据库初始化](src/storage/sqlite.rs)

## 可选入站 IP 屏蔽

Debian 13 上可安装 Python 3 和 nftables 后，给安装命令追加 `127.0.0.1:18080 --with-blocklist`。保留 `deploy/` 中的屏蔽脚本和单元文件。初次安装默认关闭。启用后，系统服务每日刷新 Spamhaus DROP 的 IPv4 与 IPv6 名单，并仅作用于配置网卡和入站 TCP 端口。刷新失败会复用最近一次有效名单。关闭后会移除专用防火墙表。 [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/)

「来源 IP → 入站 IP 屏蔽」可以查看最近 24 小时的拦截记录。每个来源显示最近一次拦截时间，每种地址最多 4096 条。已有安装可重新执行带 `--with-blocklist` 的安装命令以部署记录采集的定时器。

## 开发验证

```sh
cargo test --locked
python3 -m unittest discover -s deploy/tests -v
node --check src/web/static/dashboard.js
```

Python 测试使用模拟输入检查列表更新和防火墙规则生成。实际采集、服务安装和 nftables 联动需要 Linux 测试机。 [CI](.github/workflows/test.yml) · [部署验证脚本](deploy/smoke_test.sh)
