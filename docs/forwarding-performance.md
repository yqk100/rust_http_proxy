# 转发、缓冲与性能回归

## 哪些路径用搬运缓冲

| 路径 | 数据搬运 | 上行 / 下行缓冲 |
| --- | --- | --- |
| HTTP/1.1 CONNECT，直连或经 HTTP/HTTPS 父代理 | Tokio 双向复制；可从明文或 TLS 监听入口接入 | 8 / 12 KiB；IP 或已绑定的账号有 `total` 时为 8 / 8 KiB |
| HTTP/2 CONNECT | 在 HTTP/2 流上双向复制；底层连接仍受 TCP 层限速 | 8 / 8 KiB |
| MITM 检测为非 TLS 后回退到直连或父代理 | 将探测时读走的前缀放回字节流，再双向复制 | 8 / 8 KiB |
| 反向 WebSocket，HTTP/1.1 `101` 后 | 双向复制 WebSocket 字节流，不重新组帧 | 8 / 12 KiB；IP 有 `total` 时为 8 / 8 KiB |
| 正向 WebSocket、MITM WebSocket（含动态 Stub），`101` 后 | 双向复制字节流 | 8 / 8 KiB |
| 普通正向 HTTP（直连或父代理）、普通反向 HTTP、MITM 解密后的 HTTP | Hyper 流式转发 HTTP body；不是字节隧道 | 不套用 8/12 KiB 搬运缓冲 |

上行指客户端到上游，下行指上游到客户端。搬运缓冲在隧道建立时按方向各分配一次，不池化、不按每次写入重新分配。增大缓冲只提高一次可搬运的上限，**不会等填满才发送**。稀疏小包应能直接通过；收到一侧 EOF 只关闭对端的写方向，另一方向仍可继续搬运。放大下行缓冲的路径每条活跃隧道多占 4 KiB。

限速分两处：普通正向 HTTP 的账号限速处理 body；已绑定账号的 CONNECT 和正向 WebSocket，以及 IP 限速，处理客户端 TCP I/O（TLS 入口含外层 TLS 记录开销，见[限速配置](cli-options.md#按客户端-ip-或代理用户名限速)）。发送端的大块写入和普通正向 HTTP 的响应体会按额度批量放行；普通正向 HTTP 上传只有在账号规则有 `total` 时才使用同样的批量门槛，以免与隧道下行争用时不断用掉零散额度。约 5 ms 是计算批量额度的补充时间窗，**不是固定等待，也不是等待上限**。短尾只需等到自身所需额度；`Pending`、I/O 错误不扣额度，短读/短写只结算实际传输的字节数。共享配额限制合计速率，不承诺各连接或方向的最低带宽。

## 常规回归：`cargo test`

```sh
cargo test --locked -p rust_http_proxy
# 单独重复检查账号总额度竞争场景：
cargo test --locked -p rust_http_proxy proxy_username_shares_one_budget
```

| 要防的回归 | 用例位置 |
| --- | --- |
| 8/12 KiB 选档错误、短消息被攒到缓冲填满 | `proxy/tunnel.rs`：HTTP 版本、IP/账号共享规则选档；用容量 4 字节的双向流验证两个方向的小写入 |
| TCP 隧道丢字节、吞尾、客户端半关闭后下行提前断开、计量重复或漏计 | `traffic_regression_e2e_tests.rs`、`forward_bypass_e2e_tests.rs`、`traffic_shaping_e2e_tests.rs`：直连、HTTP/HTTPS 父代理、TLS 入口 H1/H2、MITM 非 TLS 回退；使用超过 8/12 KiB 的不均匀数据和短尾回显。相关计量用例断言精确字节数 |
| 普通 HTTP 被改成攒满一块或整包才转发 | `reverse_proxy_e2e_tests.rs::ordinary_http_streams_small_prefixes_before_the_rest_in_both_directions`：直连正向、经父代理的正向和普通反向；每个发送端等到对端收到短前缀后才发送其余数据，不靠固定睡眠猜测是否流式交付。HTTP/2 路由和复用、MITM SSE 流式响应另有既有回归 |
| WebSocket 跨多块搬运损坏数据，或把非 `101` 当作隧道 | `websocket_e2e_tests.rs`、`forward_bypass_e2e_tests.rs`、`reuse_regression_e2e_tests.rs`：反代、父代理、MITM 大帧；以及正向、反向和 MITM 的失败升级。反代还检查客户端半关闭后回显完整 |
| 共享限速额度算错、竞争导致 HTTP 上传尾段无法完成 | `traffic_shaping.rs` 的暂停时钟测试验证批量门槛、短尾、短写和 trailers；`traffic_shaping_e2e_tests.rs` 让同一账号的多路 CONNECT 下载与 HTTP 上传争用总额度，并验证跨 IP/端口、方向和 TLS 计量 |

常规测试不比较吞吐或 CPU。限速端到端用例只用宽松的时间界限验证限速确实生效、传输能够完成；精确的额度行为由暂停时钟测试验证。

## 本地 A/B 性能回归

`benchmarks/forwarding.go` 只用 Go 标准库（Go 1.21+）；在 macOS/Linux 上用真实 release 代理进程、临时证书和本地上游跑端到端测试。所有测试监听都绑定到 IPv4 回环，不使用外部服务，不修改系统信任；TLS 客户端验证临时证书。准备同一平台、工具链和编译特性的基线与候选版本。**构建候选前先把基线二进制另存到不同文件**，例如在独立检出的基线目录运行同一个构建命令后复制产物。

```sh
cargo build --release --locked -p rust_http_proxy --bin rust_http_proxy

# 冒烟：所有场景各跑一次，验证代理启动、协议和实际收到的字节数。
go run benchmarks/forwarding.go -repeat=1 -mib=4 -limited-kib=1024

# 正式对比：每种版本三轮；不传 -cases 则包含所有场景。
go run benchmarks/forwarding.go \
  -baseline=/path/to/baseline/rust_http_proxy \
  -candidate=target/release/rust_http_proxy \
  -cases=connect,connect-tls,connect-parent,connect-tls-shared,mixed-total,reverse-ws,reverse-ws-tls \
  -mib=2048 -repeat=3 > forwarding-results.csv
```

| 场景名 | 工作负载 |
| --- | --- |
| `connect`, `connect-tls`, `connect-parent` | H1 CONNECT 大块下行：明文直连、TLS 入口直连、明文经 HTTP 父代理 |
| `connect-ip-download`, `connect-tls-upload` | IP 单方向 CONNECT 下行、TLS 入口账号单方向 CONNECT 上行；限额均为 100 Mbit/s |
| `connect-tls-shared` | 默认 64 条 TLS CONNECT 共用 100 Mbit/s 账号下行桶；可用 `-shared-connections` 调整 |
| `mixed-total` | 默认 4 条 CONNECT 下载 + 4 条普通正向 HTTP POST 上传，共用 100 Mbit/s 账号总桶；`-mixed-connections` 设偶数 |
| `forward-get`, `forward-post`, `reverse-get`, `reverse-post`, `reverse-get-tls`, `reverse-post-tls` | 普通 HTTP/1.1 上传或下载；作为流式 HTTP 对照，不走隧道缓冲 |
| `reverse-ws`, `reverse-ws-tls` | 明文或 TLS 入口的反向 WebSocket 持续下行，每帧最多 32 KiB |

- 基线与候选交替运行；每个样本启动新代理。`gbps` 用应用 payload 字节数除以从客户端开始到最后一条传输完成的墙钟时间；不把 HTTP/TLS/WebSocket 头算入有效吞吐。`proxy_cpu_s_per_gib` 是代理进程 user + system CPU 核秒除以有效 GiB，包含启动和连接建立，不包含客户端及上游进程的 CPU。冒烟样本太小，不宜比较 CPU/GiB；正式测量可增加 `-mib` 或 `-limited-kib`，默认限速样本总计 32 MiB。
- 传输失败或超时会在 CSV 标 `failed`、在 stderr 记录路径和日志尾部，继续跑其他样本，最终退出非零。有失败的版本不取成功样本的中位数，也不做该场景的比率比较。`-timeout` 可按传输量调整；不要把延长超时当成修复竞争问题。
- 默认不硬编码性能阈值。有专用、稳定压测机时，可按所选场景加 `-min-throughput-ratio=0.90 -max-cpu-ratio=1.10`，比较候选/基线中位数；不要把这些示例比例当作每个平台的固定门槛。限速用例优先看是否完成，再看相同吞吐下的 CPU/GiB。回环结果不能外推真实网络尾延迟、Linux 软中断、网卡包数或锁等待时间；减少应用 `write()` 次数不等于减少 TCP 段。

### 已复现实测（2026-12-24，macOS arm64 回环）

基线为 `3a0a083`，候选为 12 KiB 下行及共享 HTTP 上传批量放行的实现；release，非限速每轮 2 GiB，限速每轮合计 32 MiB。下表为各版本三轮中位数，不是 CI 门槛。

| 场景 | Gbit/s：基线 → 候选 | 代理核秒/GiB：基线 → 候选 |
| --- | ---: | ---: |
| 明文 CONNECT 直连 | 33.45 → 44.43 | 0.310 → 0.236 |
| TLS 入口 CONNECT 直连 | 19.46 → 23.92 | 0.411 → 0.324 |
| CONNECT 经 HTTP 父代理 | 32.87 → 42.50 | 0.309 → 0.269 |
| 单条 IP 限速 CONNECT 下行 | 0.100 → 0.100 | 4.80 → 4.22 |
| 64 条 TLS CONNECT 共享下行 | 0.098 → 0.098 | 41.66 → 36.63 |
| TLS CONNECT 限速上传 | 约 0.100 → 约 0.100 | 90.86 → 90.86 |
| 明文反向 WebSocket | 32.65 → 42.53 | 0.319 → 0.249 |
| TLS 入口反向 WebSocket | 19.13 → 24.88 | 0.412 → 0.331 |
| 普通反代 POST | 74.42 → 74.58 | 0.125 → 0.126 |

`mixed-total` 单独以 `-timeout=12s` 对比：基线三轮均报 `forward-post` 超时，候选三轮全部完成，吞吐中位数 0.100 Gbit/s、CPU 9.43 核秒/GiB。基线另一次运行曾完成一轮后超时，不应把失败场景表述为每次必现，更不能用幸存样本算基线速率。纯 CONNECT 持续双向跑满时的方向公平性没有作为本次验收保证。

没有保留的候选方案：16 KiB 下行在前期不限速 TLS 回环里不如 12 KiB；单纯加大上传没有稳定收益；普通反代透传 vectored write 的实验没有一致改善，因此不改变普通 HTTP 转发。若要重评这些方案，可将各实现单独编成 release 二进制，用同一个压测器做 A/B，不需要加入生产配置开关。缓冲池化和“锁内预扣、锁外 I/O、重新加锁结算”也未采用；后者必须重新证明部分 I/O、失败、额度返还和并发在途额度的语义。
