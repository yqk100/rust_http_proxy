use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::{Engine, engine::general_purpose::STANDARD};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::{
    TlsConnector,
    rustls::{
        ClientConfig, RootCertStore,
        pki_types::{CertificateDer, ServerName, pem::PemObject},
    },
};

use crate::DynError;
use crate::e2e_test_support::{
    assert_bulk_tunnel_echo, assert_ok, assert_switching_protocols, read_http_head, read_response,
    read_ws_frame_payload, remove_temp_dir, reserve_dual_stack_port, start_proxy, start_tcp_half_close_echo_server,
    timeout_step, unique_temp_dir, write_masked_text_frame, write_test_tls_cert,
};

const TRANSFER_BYTES: usize = 1_250_000;
const EXPECTED_MIN: Duration = Duration::from_millis(925);
const DEADLINE: Duration = Duration::from_secs(10);

#[derive(Clone, Copy)]
enum Transfer {
    HttpUpload,
    HttpDownload,
    ConnectDownload,
}

use Transfer::{ConnectDownload, HttpDownload, HttpUpload};

#[tokio::test]
async fn client_ip_caps_upload_plus_download_across_users_and_ports() -> Result<(), DynError> {
    let second_port = reserve_dual_stack_port()?;
    let proxy = start_proxy(vec![
        "--port".into(),
        second_port.to_string(),
        "--users=alice:fixture".into(),
        "--users=bob:fixture".into(),
        "--client-ip-rate-limit=127.0.0.1=20000000".into(),
        "--proxy-user-rate-limit=alice=100000000".into(),
    ])
    .await?;
    let first = SocketAddr::from((Ipv4Addr::LOCALHOST, proxy.port));
    let second = SocketAddr::from((Ipv4Addr::LOCALHOST, second_port));
    let start = Instant::now();
    timeout(DEADLINE, async {
        tokio::try_join!(
            transfer(first, "alice", HttpUpload, TRANSFER_BYTES),
            transfer(second, "bob", ConnectDownload, TRANSFER_BYTES)
        )
    })
    .await??;
    assert!(start.elapsed() >= EXPECTED_MIN, "IP limit did not aggregate both directions: {:?}", start.elapsed());
    proxy.shutdown().await
}

#[tokio::test]
async fn proxy_username_shares_one_budget_across_ips_and_http_and_connect() -> Result<(), DynError> {
    let proxy = start_proxy(vec![
        "--users=alice:fixture".into(),
        "--proxy-user-rate-limit=alice=20000000".into(),
        "--client-ip-rate-limit=127.0.0.1=100000000".into(),
    ])
    .await?;
    let ipv4 = SocketAddr::from((Ipv4Addr::LOCALHOST, proxy.port));
    let ipv6 = SocketAddr::from((Ipv6Addr::LOCALHOST, proxy.port));
    let start = Instant::now();
    timeout(DEADLINE, async {
        // Several tunnel writers race the HTTP body for the same account bucket.
        tokio::try_join!(
            transfer(ipv4, "alice", ConnectDownload, TRANSFER_BYTES / 4),
            transfer(ipv4, "alice", ConnectDownload, TRANSFER_BYTES / 4),
            transfer(ipv4, "alice", ConnectDownload, TRANSFER_BYTES / 4),
            transfer(ipv4, "alice", ConnectDownload, TRANSFER_BYTES / 4),
            transfer(ipv6, "alice", HttpUpload, TRANSFER_BYTES + 37),
        )
    })
    .await??;
    assert!(start.elapsed() >= EXPECTED_MIN, "user limit did not aggregate both directions: {:?}", start.elapsed());
    proxy.shutdown().await
}

#[tokio::test]
async fn unmatched_client_and_user_are_not_shaped_by_a_forwarded_header() -> Result<(), DynError> {
    let proxy = start_proxy(vec![
        "--users=alice:fixture".into(),
        "--users=bob:fixture".into(),
        "--proxy-user-rate-limit=bob=1".into(),
        "--client-ip-rate-limit=192.0.2.1=1".into(),
    ])
    .await?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, proxy.port));
    timeout(DEADLINE, transfer(addr, "alice", HttpUpload, TRANSFER_BYTES)).await??;
    proxy.shutdown().await
}

#[tokio::test]
async fn ip_upload_only_leaves_connect_download_unlimited() -> Result<(), DynError> {
    let proxy = start_proxy(vec![
        "--users=alice:fixture".into(),
        "--client-ip-rate-limit=127.0.0.1=upload:64000".into(),
    ])
    .await?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, proxy.port));
    // The request headers consume upload credit, but the bulk download would take over 150s if also limited.
    timeout(DEADLINE, transfer(addr, "alice", ConnectDownload, TRANSFER_BYTES)).await??;
    let start = Instant::now();
    timeout(DEADLINE, transfer(addr, "alice", HttpUpload, 8_000)).await??;
    assert!(start.elapsed() >= EXPECTED_MIN, "IP upload limit not applied: {:?}", start.elapsed());
    proxy.shutdown().await
}

#[tokio::test]
async fn user_download_only_shapes_http_response_but_not_request_body() -> Result<(), DynError> {
    let proxy = start_proxy(vec![
        "--users=alice:fixture".into(),
        "--proxy-user-rate-limit=alice=download:64000".into(),
    ])
    .await?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, proxy.port));
    timeout(DEADLINE, transfer(addr, "alice", HttpUpload, TRANSFER_BYTES)).await??;
    let start = Instant::now();
    timeout(DEADLINE, transfer(addr, "alice", HttpDownload, 8_000)).await??;
    assert!(start.elapsed() >= EXPECTED_MIN, "user download limit not applied: {:?}", start.elapsed());
    proxy.shutdown().await
}

#[tokio::test]
async fn http2_connect_first_account_limit_shapes_the_shared_socket() -> Result<(), DynError> {
    use http_body_util::Empty;
    use hyper::{Request, body::Bytes, client::conn::http2};
    use hyper_util::rt::{TokioExecutor, TokioIo};

    let (proxy, tls, tmp) = start_tls_proxy(
        vec![
            "--users=alice:fixture".into(),
            "--users=bob:fixture".into(),
            "--users=carol:fixture".into(),
            "--proxy-user-rate-limit=alice=download:8000".into(),
            "--proxy-user-rate-limit=carol=download:80".into(),
        ],
        b"h2",
    )
    .await?;
    let (mut sender, connection) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await?;
    let driver = tokio::spawn(connection);
    let result = timeout(DEADLINE, async {
        let mut tunnels = Vec::new();
        for (user, password) in [
            ("carol", "wrong"),
            ("bob", "fixture"),
            ("alice", "fixture"),
            ("carol", "fixture"),
        ] {
            let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let request = Request::builder()
                .method(http::Method::CONNECT)
                .version(http::Version::HTTP_2)
                .uri(
                    http::Uri::builder()
                        .authority(origin.local_addr()?.to_string())
                        .build()?,
                )
                .header(
                    http::header::PROXY_AUTHORIZATION,
                    format!("Basic {}", STANDARD.encode(format!("{user}:{password}"))),
                )
                .body(Empty::<Bytes>::new())?;
            let response = sender.send_request(request).await?;
            assert_eq!(response.version(), http::Version::HTTP_2);
            if password == "wrong" {
                assert_eq!(response.status(), http::StatusCode::PROXY_AUTHENTICATION_REQUIRED);
                continue;
            }
            assert_eq!(response.status(), http::StatusCode::OK);
            let tunnel = TokioIo::new(hyper::upgrade::on(response).await?);
            tunnels.push((tunnel, origin.accept().await?.0));
        }
        let [(mut bob, mut bob_origin), _alice, (mut carol, mut carol_origin)] = tunnels
            .try_into()
            .unwrap_or_else(|_| unreachable!("opened three tunnels"));

        // Bob's unlimited stream was established first, but Alice's rule limits it too.
        let start = Instant::now();
        bob_origin.write_all(&[9; 1024]).await?;
        let mut bob_bytes = [0; 1024];
        bob.read_exact(&mut bob_bytes).await?;
        assert_eq!(bob_bytes, [9; 1024]);
        assert!(start.elapsed() >= EXPECTED_MIN, "an existing HTTP/2 stream bypassed the socket limit");

        // Carol must use Alice's earlier socket limit, not overwrite it or be limited twice.
        carol_origin.write_all(&[7; 400]).await?;
        let mut carol_bytes = [0; 400];
        timeout(Duration::from_secs(3), carol.read_exact(&mut carol_bytes)).await??;
        assert_eq!(carol_bytes, [7; 400]);
        Ok::<_, DynError>(())
    })
    .await;
    driver.abort();
    let _ = driver.await;
    result??;
    proxy.shutdown().await?;
    remove_temp_dir(tmp)?;
    Ok(())
}

#[tokio::test]
async fn https_connect_moves_bulk_and_preserves_half_close_over_h1_and_h2() -> Result<(), DynError> {
    use http_body_util::Empty;
    use hyper::{Request, body::Bytes, client::conn::http2};
    use hyper_util::rt::{TokioExecutor, TokioIo};

    for alpn in [b"http/1.1".as_slice(), b"h2".as_slice()] {
        let upstream = start_tcp_half_close_echo_server().await?;
        let (proxy, mut tls, tmp) = start_tls_proxy(Vec::new(), alpn).await?;
        if alpn == b"h2" {
            let (mut sender, connection) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await?;
            let driver = tokio::spawn(connection);
            let request = Request::builder()
                .method(http::Method::CONNECT)
                .version(http::Version::HTTP_2)
                .uri(http::Uri::builder().authority(upstream.addr.to_string()).build()?)
                .body(Empty::<Bytes>::new())?;
            let result = timeout_step("H2 bulk CONNECT", async {
                let response = sender.send_request(request).await?;
                assert_eq!(response.status(), http::StatusCode::OK);
                let mut tunnel = TokioIo::new(hyper::upgrade::on(response).await?);
                assert_bulk_tunnel_echo(&mut tunnel).await.map_err(DynError::from)
            })
            .await;
            driver.abort();
            let _ = driver.await;
            result?;
        } else {
            let target = upstream.addr;
            tls.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
                .await?;
            assert_ok(&timeout_step("TLS H1 bulk CONNECT", read_http_head(&mut tls)).await?)?;
            assert_bulk_tunnel_echo(&mut tls).await?;
        }
        upstream.task.await??;
        proxy.shutdown().await?;
        remove_temp_dir(tmp)?;
    }
    Ok(())
}

#[tokio::test]
async fn https_connect_user_upload_includes_outer_tls_records() -> Result<(), DynError> {
    let (proxy, mut tls, tmp) = start_tls_proxy(
        vec![
            "--users=alice:fixture".into(),
            "--proxy-user-rate-limit=alice=upload:1600".into(),
        ],
        b"http/1.1",
    )
    .await?;
    timeout(DEADLINE, async move {
        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let target = upstream.local_addr()?;
        let auth = STANDARD.encode("alice:fixture");
        tls.write_all(
            format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {auth}\r\n\r\n")
                .as_bytes(),
        )
        .await?;
        assert_ok(&read_http_head(&mut tls).await?)?;
        let (mut upstream, _) = upstream.accept().await?;

        // 64 tunnel bytes would take ~0.32s at 200 B/s. In sixteen TLS records
        // they occupy at least 416 TCP payload bytes and take about two seconds.
        let start = Instant::now();
        for _ in 0..16 {
            tls.write_all(b"data").await?;
            tls.flush().await?;
        }
        let mut received = [0; 64];
        upstream.read_exact(&mut received).await?;
        assert_eq!(received.as_slice(), b"data".repeat(16));
        assert!(
            start.elapsed() >= Duration::from_millis(1750),
            "only tunnel plaintext was limited: {:?}",
            start.elapsed()
        );
        Ok::<_, DynError>(())
    })
    .await??;
    proxy.shutdown().await?;
    remove_temp_dir(tmp)?;
    Ok(())
}

#[tokio::test]
async fn https_forward_websocket_limits_the_101_and_outer_tls_records() -> Result<(), DynError> {
    let (proxy, mut tls, tmp) = start_tls_proxy(
        vec![
            "--users=alice:fixture".into(),
            "--proxy-user-rate-limit=alice=upload:1600,download:8000".into(),
        ],
        b"http/1.1",
    )
    .await?;
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let target = origin.local_addr()?;
    timeout(DEADLINE, async move {
        let upstream = async {
            let (mut io, _) = origin.accept().await?;
            let head = read_http_head(&mut io).await?;
            assert!(head.starts_with("GET /ws HTTP/1.1"), "{head}");
            io.write_all(
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nX-Padding: {}\r\n\r\n",
                    "x".repeat(1024)
                )
                .as_bytes(),
            )
            .await?;
            for _ in 0..16 {
                assert_eq!(read_ws_frame_payload(&mut io).await?, b"data");
            }
            io.write_all(b"\x81\x02ok").await?;
            Ok::<_, DynError>(())
        };
        let client = async {
            let auth = STANDARD.encode("alice:fixture");
            let start = Instant::now();
            tls.write_all(
                format!("GET http://{target}/ws HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {auth}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").as_bytes(),
            )
            .await?;
            assert_switching_protocols(&read_http_head(&mut tls).await?)?;
            assert!(start.elapsed() >= EXPECTED_MIN, "the 101 bypassed the download limit");

            // 16 ten-byte frames take ~0.8s at 200 B/s without TLS, but ~2.56s
            // when each is sent in its own TLS record (at least 22 bytes of overhead each).
            let start = Instant::now();
            for _ in 0..16 {
                write_masked_text_frame(&mut tls, b"data").await?;
                tls.flush().await?;
            }
            assert_eq!(read_ws_frame_payload(&mut tls).await?, b"ok");
            assert!(start.elapsed() >= Duration::from_secs(2), "outer TLS bytes bypassed the upload limit");
            Ok::<_, DynError>(())
        };
        tokio::try_join!(upstream, client)?;
        Ok::<_, DynError>(())
    })
    .await??;
    proxy.shutdown().await?;
    remove_temp_dir(tmp)?;
    Ok(())
}

#[tokio::test]
async fn https_forward_websocket_rejection_does_not_bind_the_socket() -> Result<(), DynError> {
    let (proxy, mut tls, tmp) = start_tls_proxy(
        vec![
            "--users=alice:fixture".into(),
            "--proxy-user-rate-limit=alice=download:80".into(),
        ],
        b"http/1.1",
    )
    .await?;
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let target = origin.local_addr()?;
    timeout(DEADLINE, async move {
        let upstream = async {
            let (mut io, _) = origin.accept().await?;
            read_http_head(&mut io).await?;
            io.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
        };
        let client = async {
            let auth = STANDARD.encode("alice:fixture");
            tls.write_all(
                format!("GET http://{target}/ws HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {auth}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").as_bytes(),
            )
            .await?;
            // At 10 B/s, even the error response could not finish before the deadline if bound.
            let (head, _) = read_response(&mut tls).await?;
            assert_eq!(head.split_whitespace().nth(1), Some("500"), "{head}");
            tls.write_all(b"GET /ip HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await?;
            assert_ok(&read_http_head(&mut tls).await?)?;
            Ok::<_, std::io::Error>(())
        };
        tokio::try_join!(upstream, client)
    })
    .await??;
    proxy.shutdown().await?;
    remove_temp_dir(tmp)?;
    Ok(())
}

#[tokio::test]
async fn ip_rules_preserve_https_listener_and_axum_connect_info() -> Result<(), DynError> {
    let (proxy, mut tls, tmp) =
        start_tls_proxy(vec!["--client-ip-rate-limit=127.0.0.1=20000000".into()], b"http/1.1").await?;
    timeout(DEADLINE, async move {
        tls.write_all(b"GET /ip HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        assert_ok(&read_http_head(&mut tls).await?)?;
        let mut body = String::new();
        tls.read_to_string(&mut body).await?;
        assert!(body.contains("127.0.0.1"), "{body:?}");
        Ok::<(), DynError>(())
    })
    .await??;
    proxy.shutdown().await?;
    remove_temp_dir(tmp)?;
    Ok(())
}

async fn start_tls_proxy(
    args: Vec<String>, alpn: &[u8],
) -> Result<
    (crate::e2e_test_support::RunningProxy, tokio_rustls::client::TlsStream<TcpStream>, std::path::PathBuf),
    DynError,
> {
    let tmp = unique_temp_dir("rust_http_proxy_shaped_tls")?;
    let cert = write_test_tls_cert(&tmp)?;
    let mut proxy_args = vec![
        "--over-tls".into(),
        "--cert".into(),
        cert.cert_path.to_string_lossy().into(),
        "--key".into(),
        cert.key_path.to_string_lossy().into(),
    ];
    proxy_args.extend(args);
    let proxy = start_proxy(proxy_args).await?;
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(&cert.cert_path)?)?;
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    let connector = TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy.port)).await?;
    let tls = timeout(DEADLINE, connector.connect(ServerName::try_from("localhost")?, tcp)).await??;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(alpn));
    Ok((proxy, tls, tmp))
}

async fn transfer(proxy: SocketAddr, user: &str, mode: Transfer, len: usize) -> Result<(), DynError> {
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let target = upstream.local_addr()?;
    let mut client = TcpStream::connect(proxy).await?;
    let auth = STANDARD.encode(format!("{user}:fixture"));
    let client_side = async {
        let request = match mode {
            HttpUpload => format!(
                "POST http://{target}/upload HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {auth}\r\nX-Forwarded-For: 192.0.2.1\r\nContent-Length: {len}\r\n\r\n"
            ),
            HttpDownload => format!(
                "GET http://{target}/download HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
            ),
            ConnectDownload => {
                format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {auth}\r\n\r\n")
            }
        };
        client.write_all(request.as_bytes()).await?;
        if matches!(mode, HttpUpload) {
            client.write_all(&vec![7; len]).await?;
            assert_ok(&read_http_head(&mut client).await?)?;
        } else {
            assert_ok(&read_http_head(&mut client).await?)?;
            let mut received = vec![0; len];
            client.read_exact(&mut received).await?;
            assert!(received.iter().all(|&v| v == 9));
        }
        Ok::<(), DynError>(())
    };
    let upstream_side = async {
        let (mut io, _) = upstream.accept().await?;
        match mode {
            HttpUpload => {
                let head = read_http_head(&mut io).await?;
                assert!(head.starts_with("POST /upload HTTP/1.1"), "{head:?}");
                let mut received = vec![0; len];
                io.read_exact(&mut received).await?;
                assert!(received.iter().all(|&v| v == 7));
                io.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await?;
            }
            HttpDownload => {
                let head = read_http_head(&mut io).await?;
                assert!(head.starts_with("GET /download HTTP/1.1"), "{head:?}");
                io.write_all(
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n").as_bytes(),
                )
                .await?;
                io.write_all(&vec![9; len]).await?;
            }
            ConnectDownload => io.write_all(&vec![9; len]).await?,
        }
        Ok::<(), DynError>(())
    };
    tokio::try_join!(client_side, upstream_side)?;
    Ok(())
}
