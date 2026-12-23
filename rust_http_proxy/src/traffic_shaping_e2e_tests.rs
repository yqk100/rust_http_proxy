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
    assert_ok, read_http_head, remove_temp_dir, reserve_dual_stack_port, start_proxy, unique_temp_dir,
    write_test_tls_cert,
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
        tokio::try_join!(
            transfer(ipv4, "alice", ConnectDownload, TRANSFER_BYTES),
            transfer(ipv6, "alice", HttpUpload, TRANSFER_BYTES)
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
async fn ip_rules_preserve_https_listener_and_axum_connect_info() -> Result<(), DynError> {
    let tmp = unique_temp_dir("rust_http_proxy_shaped_tls")?;
    let cert = write_test_tls_cert(&tmp)?;
    let proxy = start_proxy(vec![
        "--over-tls".into(),
        "--cert".into(),
        cert.cert_path.to_string_lossy().into(),
        "--key".into(),
        cert.key_path.to_string_lossy().into(),
        "--client-ip-rate-limit=127.0.0.1=20000000".into(),
    ])
    .await?;
    timeout(DEADLINE, async {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_file(&cert.cert_path)?)?;
        let config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let io = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy.port)).await?;
        let mut tls = connector.connect(ServerName::try_from("localhost")?, io).await?;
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
