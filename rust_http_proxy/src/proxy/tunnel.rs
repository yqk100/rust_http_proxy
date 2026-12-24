use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use hyper::upgrade::{OnUpgrade, Upgraded};
use hyper::{Request, Response, Version};
use hyper_util::rt::TokioIo;
use io_x::{CounterIO, TimeoutIO};
use log::{debug, warn};
use prom_label::LabelImpl;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::pin;

use crate::{METRICS, config::Config, traffic_shaping::SocketUserLimit};

use super::connect::connect_with_preference;
use super::labels::{AccessLabel, TunnelHandshakeLabel};

pub(super) const DEFAULT_TUNNEL_BUF_SIZE: usize = 8 * 1024;
const BULK_DOWNLOAD_BUF_SIZE: usize = 12 * 1024;

pub(super) fn tunnel_download_buf_size<B>(config: &Config, req: &Request<B>, peer_ip: IpAddr) -> usize {
    // Keep the original write size for shared up/down quotas and multiplexed streams.
    if req.version() != Version::HTTP_11
        || config
            .client_ip_limits
            .get(&peer_ip.to_canonical())
            .is_some_and(|limit| limit.spec().total.is_some())
        || req
            .extensions()
            .get::<SocketUserLimit>()
            .is_some_and(SocketUserLimit::has_total)
    {
        DEFAULT_TUNNEL_BUF_SIZE
    } else {
        BULK_DOWNLOAD_BUF_SIZE
    }
}

/// WebSocket 双向数据转发 - 统一版本
/// 支持可选的流量统计
async fn tunnel_websocket_upgraded(
    client: Upgraded, upstream: Upgraded, traffic_label: Option<AccessLabel>, download_buf_size: usize,
) -> io::Result<()> {
    let mut client_io = TokioIo::new(client);
    let mut upstream_io = TokioIo::new(upstream);

    // 如果提供了流量标签，则使用 CounterIO 进行流量统计
    if let Some(label) = traffic_label {
        let mut client_counter = CounterIO::new(client_io, METRICS.proxy_traffic.clone(), LabelImpl::new(label));
        tokio::io::copy_bidirectional_with_sizes(
            &mut client_counter,
            &mut upstream_io,
            DEFAULT_TUNNEL_BUF_SIZE,
            download_buf_size,
        )
        .await?;
    } else {
        // 不进行流量统计，直接转发
        tokio::io::copy_bidirectional_with_sizes(
            &mut client_io,
            &mut upstream_io,
            DEFAULT_TUNNEL_BUF_SIZE,
            download_buf_size,
        )
        .await?;
    }

    Ok(())
}

/// 拨号并记录隧道建立耗时。计时只覆盖 TCP，不含之后的 TLS 或 CONNECT。
pub(super) async fn dial_timed_tunnel(target: &str, ipv6_first: Option<bool>) -> io::Result<TcpStream> {
    let started = Instant::now();
    let stream = connect_with_preference(target, ipv6_first).await?;
    METRICS
        .tunnel_bypass_setup_duration
        .get_or_create(&LabelImpl::new(TunnelHandshakeLabel {
            target: target.to_owned(),
        }))
        .observe(started.elapsed().as_millis() as f64);
    Ok(stream)
}

/// 直连 CONNECT 目标，流量按 `access_label` 计数。
pub(super) async fn dial_direct_tunnel(
    kind: &str, access_label: AccessLabel, client_socket_addr: SocketAddr, ipv6_first: Option<bool>,
) -> io::Result<CounterIO<TcpStream, LabelImpl<AccessLabel>>> {
    let target_stream = dial_timed_tunnel(&access_label.target, ipv6_first).await?;
    log_tunnel_path(kind, &access_label, client_socket_addr, target_stream.peer_addr());
    Ok(CounterIO::new(target_stream, METRICS.proxy_traffic.clone(), LabelImpl::new(access_label)))
}

fn log_tunnel_path(
    kind: &str, access_label: &AccessLabel, client_socket_addr: SocketAddr, peer_addr: io::Result<SocketAddr>,
) {
    debug!(
        "[{kind} {access_label}], [true path: {} -> {}]",
        socket_label(client_socket_addr),
        peer_addr.map(socket_label).unwrap_or_else(|_| "failed".to_owned())
    );
}

fn socket_label(addr: SocketAddr) -> String {
    format!("{}:{}", addr.ip().to_canonical(), addr.port())
}

/// 上游返回 101 时才接管双向隧道。非 101 的响应怎么交给客户端，由各调用方自己决定。
pub(crate) fn promote_websocket_upgrade<B>(
    response: &mut Response<B>, client_upgrade: OnUpgrade, traffic_label: Option<AccessLabel>, scenario: &'static str,
    download_buf_size: usize,
) -> bool {
    if response.status() != http::StatusCode::SWITCHING_PROTOCOLS {
        return false;
    }
    let upstream_upgrade = hyper::upgrade::on(response);
    spawn_websocket_tunnel(client_upgrade, upstream_upgrade, traffic_label, scenario, download_buf_size);
    true
}

/// 启动 WebSocket 升级后的异步任务
/// 处理 upgrade future 的等待和双向数据转发
fn spawn_websocket_tunnel(
    client_upgrade: OnUpgrade, upstream_upgrade: OnUpgrade, traffic_label: Option<AccessLabel>, scenario: &'static str,
    download_buf_size: usize,
) {
    tokio::spawn(async move {
        match (client_upgrade.await, upstream_upgrade.await) {
            (Ok(client_upgraded), Ok(upstream_upgraded)) => {
                if let Err(e) =
                    tunnel_websocket_upgraded(client_upgraded, upstream_upgraded, traffic_label, download_buf_size)
                        .await
                {
                    warn!("[{scenario}] WebSocket tunnel error: {e:?}");
                }
            }
            (Err(e), _) => {
                warn!("[{scenario}] WebSocket client upgrade error: {e:?}");
            }
            (_, Err(e)) => {
                warn!("[{scenario}] WebSocket upstream upgrade error: {e:?}");
            }
        }
    });
}

// Build a tunnel between the client connection and the target connection.
pub(super) async fn tunnel<C, T>(client_io: C, target_io: T, download_buf_size: usize) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut client_io = client_io;
    let timed_target_io = TimeoutIO::new(target_io, crate::IDLE_TIMEOUT);
    pin!(timed_target_io);
    if download_buf_size == DEFAULT_TUNNEL_BUF_SIZE {
        tokio::io::copy_bidirectional(&mut client_io, &mut timed_target_io).await?;
    } else {
        tokio::io::copy_bidirectional_with_sizes(
            &mut client_io,
            &mut timed_target_io,
            DEFAULT_TUNNEL_BUF_SIZE,
            download_buf_size,
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Param, load_config};
    use clap::Parser;

    #[tokio::test]
    async fn tunnel_does_not_wait_for_either_buffer_to_fill() -> io::Result<()> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, duplex};

        for download_size in [DEFAULT_TUNNEL_BUF_SIZE, BULK_DOWNLOAD_BUF_SIZE] {
            let (client, mut client_peer) = duplex(4);
            let (target, mut target_peer) = duplex(4);
            let task = tokio::spawn(tunnel(client, target, download_size));
            crate::e2e_test_support::timeout_step("sparse tunnel writes", async {
                let mut byte = [0];
                client_peer.write_all(b"a").await?;
                target_peer.read_exact(&mut byte).await?;
                assert_eq!(&byte, b"a");
                target_peer.write_all(b"b").await?;
                client_peer.read_exact(&mut byte).await?;
                assert_eq!(&byte, b"b");
                client_peer.shutdown().await?;
                target_peer.shutdown().await
            })
            .await?;
            task.await.map_err(io::Error::other)??;
        }
        Ok(())
    }

    #[test]
    fn tunnel_download_buffer_keeps_shared_quotas_and_h2_at_the_default() -> Result<(), crate::DynError> {
        let config = load_config(Param::parse_from([
            "rust_http_proxy",
            "--users=alice:fixture",
            "--proxy-user-rate-limit=alice=total:20000000",
            "--client-ip-rate-limit=127.0.0.1=total:20000000",
            "--client-ip-rate-limit=127.0.0.2=download:20000000",
        ]))?;
        let mut request = Request::new(());
        let unrestricted = "127.0.0.3".parse()?;
        assert_eq!(tunnel_download_buf_size(&config, &request, unrestricted), BULK_DOWNLOAD_BUF_SIZE);
        assert_eq!(tunnel_download_buf_size(&config, &request, "127.0.0.2".parse()?), BULK_DOWNLOAD_BUF_SIZE);
        assert_eq!(tunnel_download_buf_size(&config, &request, "::ffff:127.0.0.1".parse()?), DEFAULT_TUNNEL_BUF_SIZE);

        *request.version_mut() = Version::HTTP_2;
        assert_eq!(tunnel_download_buf_size(&config, &request, unrestricted), DEFAULT_TUNNEL_BUF_SIZE);

        *request.version_mut() = Version::HTTP_11;
        let socket_limit = SocketUserLimit::default();
        request.extensions_mut().insert(socket_limit.clone());
        assert_eq!(tunnel_download_buf_size(&config, &request, unrestricted), BULK_DOWNLOAD_BUF_SIZE);
        socket_limit.bind_first(config.proxy_user_limits["alice"].clone());
        assert_eq!(tunnel_download_buf_size(&config, &request, unrestricted), DEFAULT_TUNNEL_BUF_SIZE);
        Ok(())
    }
}
