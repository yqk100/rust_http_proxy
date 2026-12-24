# 命令行参数

`--users`、`--mitm-users`、`--static-auth-users` 必须使用非空的 `username:password`；密码允许包含冒号。任意无效用户或 `--allow-serving-network` CIDR 都会导致启动失败，即使同一列表中存在其他有效条目。启动日志只记录认证用户数量，不记录密码或 Basic token。

使用 `--forward-bypass-url` 时，发往父代理的请求会移除客户端的 `Proxy-Authorization`，只使用该父代理 URL 配置的凭据；未配置父代理凭据时不发送此头。

## 按客户端 IP 或代理用户名限速

使用 `--client-ip-rate-limit IP=LIMIT` 或 `--proxy-user-rate-limit USER=LIMIT`。`LIMIT` 支持两种写法，速率均为正整数，单位是 **bit/s**：

| `LIMIT` 写法 | 含义 |
| --- | --- |
| `20000000` 或 `total:20000000` | 上行 + 下行合计 20 Mbit/s。原有纯数字写法不变。 |
| `upload:5000000` | 仅上行（客户端 → 代理）限 5 Mbit/s。 |
| `download:20000000` | 仅下行（代理 → 客户端）限 20 Mbit/s。 |
| `upload:5000000,download:20000000` | 上行、下行分别限 5 和 20 Mbit/s，没有额外的合计上限。 |
| `upload:5000000,download:20000000,total:22000000` | 上行最多 5、下行最多 20，且两者合计最多 22 Mbit/s。 |

例如，只限制 `116.231.106.109` 的上行、以及账号 `alice` 的下行（`alice` 必须已通过 `--users` 配置）：

```shell
rust_http_proxy --client-ip-rate-limit 116.231.106.109=upload:5000000 \
  --proxy-user-rate-limit alice=download:20000000
```

每个 IP 或用户名在相应选项中只能出现一次；多个方向用逗号写在同一条规则里，不要重复方向。可以重复传入选项来配置**不同** IP 或用户名。IPv6 地址可直接写，如 `2001:db8::1=download:20000000`。

- 每条规则的配额在同一个代理实例的所有连接和监听端口间共享。没配置的方向没有单独上限，但若配置了 `total`，仍占用合计配额。同一笔流量若同时命中方向、合计、IP 或用户名限额，必须满足全部适用的限额；配额不会相加。
- IP 规则匹配实际连接代理的 TCP 对端地址（IPv4 映射地址归一为 IPv4），不信任 `X-Forwarded-For`。它限制代理读写的 TCP 数据，包括 HTTP/TLS 头和应用数据，但不包含 IP/TCP 报文头和重传；操作系统的 TCP 缓冲可能短暂吸收突发上传。代理前若有改写来源地址的负载均衡、反代或 NAT，匹配的是代理实际看到的地址。
- 用户名规则以正向代理认证成功的账号为准，同一账号跨 IP、连接和监听端口共享配额。普通正向 HTTP 按请求和响应的 body 计量，不含代理连接外层的 TLS 开销；反向代理、静态文件和管理请求不会触发账号限速。
- HTTP/1.1 和 HTTP/2 CONNECT（包括直连、MITM 和父代理 bypass），以及成功升级的普通正向 WebSocket，按代理与客户端之间的 TCP payload 计量，包含外层 TLS 和 HTTP 协议开销，不含 TCP/IP 报文头及重传。首个目标有效、鉴权通过且有匹配规则的 CONNECT 在拨号前绑定账号配额；正向 WebSocket 则在上游确认 `101` 后、代理发出 `101` 前绑定，失败的升级不绑定。绑定前已经读写的字节不补扣。后续请求不覆盖也不叠加 TCP 层的账号配额；HTTP/2 同一连接上所有流（含绑定前已建立的流及不限速账号的流）都受这份配额限制。需要不同账号独立限速时，请使用不同 TCP 连接。
- CONNECT 仅支持 HTTP/1.1 和 HTTP/2；HTTP/1.0 等版本返回 `505`。处理 CONNECT 或正向 WebSocket 升级时，若账号配置了限速但入口无法提供 TCP 连接上下文，返回 `501`，不会退回到隧道内限速或放行。
- 限速控制持续传输速率，每项配额允许约 10 毫秒额度的短时突发（最低 1 字节）。以 20 Mbit/s 为例，空闲后最多积攒 25,000 字节额度。

开发和回归验证见[转发、缓冲与性能回归](forwarding-performance.md)，其中列出共享配额的端到端测试和压测命令。

## 参数列表

`rust_http_proxy` 的全部命令行参数如下（`rust_http_proxy --help` 输出）：

```shell
$ rust_http_proxy --help
A HTTP proxy server based on Hyper and Rustls, which features TLS proxy and static file serving

Usage: rust_http_proxy [OPTIONS]

Options:
      --log-dir <LOG_DIR>
          [default: /tmp]
      --log-file <LOG_FILE>
          [default: proxy.log]
  -p, --port <PORT>
          可以多次指定来实现多端口
           [default: 3128]
      --client-ip-rate-limit <IP=LIMIT>
          按 TCP 对端 IP 限速（bit/s）；LIMIT 为总速率 BPS，或 upload:BPS,download:BPS,total:BPS 的任意子集
      --proxy-user-rate-limit <USER=LIMIT>
          按已认证正向代理用户名限速（bit/s）；LIMIT 为总速率 BPS，或 upload:BPS,download:BPS,total:BPS 的任意子集
      --host <IP>
          指定监听 IP，例如 127.0.0.1、0.0.0.0、::1。未指定时默认监听 [::]
  -c, --cert <CERT>
          [default: cert.pem]
  -k, --key <KEY>
          [default: privkey.pem]
  -u, --users <USER>
          默认为空，表示不鉴权。
          格式为 'username:password'
          可以多次指定来实现多用户
  -w, --web-content-path <WEB_CONTENT_PATH>
          静态文件托管的根目录
      --static-auth-users <USER>
          --web-content-path 默认静态资源受保护路径的 Basic 认证用户，独立于 --users。
          格式为 'username:password'
          可以多次指定来实现多用户。不指定 --static-auth-path-prefix 时保护整个默认静态目录
      --static-auth-path-prefix <PATH_PREFIX>
          静态资源需要 Basic 认证的 URL 路径前缀，例如 /private 或 /downloads/secret
          可以多次指定，命中任意前缀都会要求认证。需要配合 --static-auth-users 使用
      --static-cache-max-age <SECONDS>
          未被 Basic 认证保护的静态资源响应的 Cache-Control max-age 秒数。
          被认证保护的路径始终返回 Cache-Control: private, no-store，防止 CDN 等共享缓存缓存认证内容
          [default: 600]
  -r, --referer-keywords-to-self <REFERER>
          Http Referer请求头处理
          1. 图片资源的防盗链：针对png/jpeg/jpg等文件的请求，要求Request的Referer header要么为空，要么包含配置的值
          2. 外链访问监控：如果Referer不包含配置的值，并且访问html资源时，Prometheus counter req_from_out++，用于外链访问监控
          可以多次指定，也可以不指定
      --never-ask-for-auth
          if enable, never send '407 Proxy Authentication Required' to client。
          当作为正向代理使用时建议开启，否则有被嗅探的风险。
      --allow-serving-network <CIDR>
          允许访问静态文件托管的网段白名单，格式为CIDR，例如: 192.168.1.0/24, 10.0.0.0/8
          可以多次指定来允许多个网段
          如未设置任何网段，则允许所有IP访问静态文件
  -o, --over-tls
          if enable, proxy server will listen on https
      --location-config-file <FILE_PATH>
          静态文件托管和反向代理的配置文件
      --enable-github-proxy
          是否开启github proxy
      --append-upstream-url <https://example.com>
          便捷反向代理配置
          例如：--append-upstream-url=https://cdnjs.cloudflare.com
          则访问 https://your_domain/https://cdnjs.cloudflare.com 会被代理到 https://cdnjs.cloudflare.com
      --forward-bypass-url <https://username:password@example.com:123>
          指定上游代理服务器。正向代理、非 MITM CONNECT 隧道、MITM 解密后的上游 HTTPS/WSS 请求均会经该父代理转发
      --ipv6-first <IPV6_FIRST>
          优先使用 IPv6 进行连接。true表示IPv6优先，false表示IPv4优先，不设置则保持DNS原始顺序 [possible values: true, false]
      --mitm-domain-suffix <SUFFIX>
          允许进行 HTTPS MITM 的域名后缀，可以多次指定。例如 example.com 会匹配 example.com 和 *.example.com
      --mitm-ca-cert <CERT>
          MITM 动态签发证书使用的 CA 证书 PEM 文件
      --mitm-ca-key <KEY>
          MITM 动态签发证书使用的 CA 私钥 PEM 文件
      --mitm-dump
          强制开启 MITM 明文抓取，并禁止通过控制台修改该开关（不向日志打印明文）
      --mitm-db-file <FILE_PATH>
          MITM 管理与明文记录 SQLite 文件。默认使用 <log-dir>/mitm.sqlite3
      --mitm-max-records <MITM_MAX_RECORDS>
          新 MITM 数据库的默认记录数量上限 [default: 1000]
      --mitm-body-limit-bytes <MITM_BODY_LIMIT_BYTES>
          新 MITM 数据库中单个请求或响应 body 的默认抓取字节上限 [default: 1048576]
      --mitm-stub-config-file <FILE_PATH>
          MITM stub YAML 配置文件，按 authority + path 返回静态响应或转发到 HTTP/HTTPS upstream
      --mitm-users <USER>
          MITM 管理面板（/mitm）的 Basic 认证用户。未指定时回退到 --users。
          格式为 'username:password'
          可以多次指定来实现多用户
  -h, --help
          Print help
```

各参数的详细使用方式请参考对应的功能文档：

- TLS 相关（`--cert`、`--key`、`--over-tls`）：[TLS/SSL 配置](tls.md)
- MITM 相关（`--mitm-*`）：[HTTPS MITM](mitm.md)
- 静态托管相关（`--web-content-path`、`--static-*`、`--allow-serving-network`、`--referer-keywords-to-self`）：[静态文件托管](static-file-serving.md)
- 反向代理相关（`--location-config-file`、`--enable-github-proxy`、`--append-upstream-url`）：[反向代理](reverse-proxy.md)
