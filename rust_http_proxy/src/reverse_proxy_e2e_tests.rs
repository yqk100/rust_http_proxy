use std::io;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt as _, Empty};
use hyper::{Request, body::Bytes, client::conn::http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use crate::DynError;
use crate::e2e_test_support::{
    BULK_TUNNEL_BYTES, assert_ok, read_exact_bytes, read_http_head, remove_temp_dir, start_proxy,
    start_tls_h1_routing_server, start_tls_h2_routing_server, timeout_step, unique_temp_dir,
};

const SNI: &str = "localhost";
const AUTHORITY: &str = "virtual.example.test";

#[tokio::test]
async fn reverse_http1_separates_connect_target_sni_and_authority() -> Result<(), DynError> {
    let upstream = start_tls_h1_routing_server(SNI, AUTHORITY).await?;
    run_routing_test("H1", upstream.addr.port()).await?;
    upstream.task.await??;
    Ok(())
}

#[tokio::test]
async fn reverse_http2_separates_connect_target_sni_and_authority() -> Result<(), DynError> {
    let upstream = start_tls_h2_routing_server(SNI, AUTHORITY).await?;
    run_routing_test("H2", upstream.addr.port()).await?;
    upstream.task.await??;
    Ok(())
}

#[tokio::test]
async fn reverse_auto_routes_http1_inbound_to_http1_upstream() -> Result<(), DynError> {
    let upstream = start_tls_h1_routing_server(SNI, AUTHORITY).await?;
    run_routing_test("AUTO", upstream.addr.port()).await?;
    upstream.task.await??;
    Ok(())
}

#[tokio::test]
async fn reverse_auto_routes_http2_inbound_to_http2_upstream() -> Result<(), DynError> {
    let upstream = start_tls_h2_routing_server(SNI, AUTHORITY).await?;
    let (proxy, temp_dir) = start_routing_proxy("AUTO", upstream.addr.port()).await?;

    let stream = TcpStream::connect(("127.0.0.1", proxy.port)).await?;
    let (mut sender, connection) = http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(stream))
        .await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = Request::builder()
        .method("GET")
        .uri("http://incoming.example.test/proxy/check")
        .version(hyper::Version::HTTP_2)
        .body(Empty::<Bytes>::new())?;
    let response = sender.send_request(request).await?;
    assert_eq!(response.status(), hyper::StatusCode::OK);
    assert_eq!(response.into_body().collect().await?.to_bytes(), Bytes::from_static(b"ok"));

    proxy.shutdown().await?;
    upstream.task.await??;
    remove_temp_dir(temp_dir)?;
    Ok(())
}

async fn run_routing_test(version: &str, upstream_port: u16) -> Result<(), DynError> {
    let (proxy, temp_dir) = start_routing_proxy(version, upstream_port).await?;

    let mut stream = TcpStream::connect(("127.0.0.1", proxy.port)).await?;
    stream
        .write_all(b"GET /proxy/check HTTP/1.1\r\nHost: incoming.example.test\r\nConnection: close\r\n\r\n")
        .await?;
    let response_head = read_http_head(&mut stream).await?;
    if let Err(error) = assert_ok(&response_head) {
        let mut response_body = Vec::new();
        stream.read_to_end(&mut response_body).await?;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{error}; body={}", String::from_utf8_lossy(&response_body)),
        )
        .into());
    }
    let mut body = [0u8; 2];
    stream.read_exact(&mut body).await?;
    assert_eq!(&body, b"ok");

    proxy.shutdown().await?;
    remove_temp_dir(temp_dir)?;
    Ok(())
}

async fn start_routing_proxy(
    version: &str, upstream_port: u16,
) -> Result<(crate::e2e_test_support::RunningProxy, std::path::PathBuf), DynError> {
    let temp_dir = unique_temp_dir("rust_http_proxy_reverse_routing")?;
    let config_path = temp_dir.join("locations.yaml");
    std::fs::create_dir_all(&temp_dir)?;
    std::fs::write(
        &config_path,
        format!(
            "default_host:\n  - location: /proxy/\n    upstream:\n      url_base: https://physical.invalid/backend/\n      connect_to: 127.0.0.1:{upstream_port}\n      tls_server_name: {SNI}\n      authority: {AUTHORITY}\n      version: {version}\n"
        ),
    )?;
    let proxy = start_proxy(vec![
        "--location-config-file".to_owned(),
        config_path.to_string_lossy().into_owned(),
    ])
    .await?;
    Ok((proxy, temp_dir))
}

#[tokio::test]
async fn ordinary_http_streams_small_prefixes_before_the_rest_in_both_directions() -> Result<(), DynError> {
    let dir = unique_temp_dir("rust_http_proxy_streaming_http")?;
    std::fs::create_dir_all(&dir)?;
    let config = dir.join("locations.yaml");
    let auth = STANDARD.encode("alice:fixture");
    for route in ["forward", "parent", "reverse"] {
        let origin = TcpListener::bind(("127.0.0.1", 0)).await?;
        let addr = origin.local_addr()?;
        let (uri, expected_upstream_uri, args) = match route {
            "reverse" => {
                std::fs::write(
                    &config,
                    format!(
                        "default_host:\n  - location: /proxy/\n    upstream:\n      url_base: http://{addr}/\n      version: H1\n"
                    ),
                )?;
                (
                    "/proxy/stream".to_owned(),
                    "/stream".to_owned(),
                    vec!["--location-config-file".into(), config.to_string_lossy().into_owned()],
                )
            }
            _ => {
                let mut args = vec![
                    "--users=alice:fixture".into(),
                    "--proxy-user-rate-limit=alice=total:8000000".into(),
                ];
                let uri = format!("http://{addr}/stream");
                let upstream_uri = if route == "parent" {
                    args.push(format!("--forward-bypass-url=http://{addr}"));
                    uri.clone()
                } else {
                    "/stream".to_owned()
                };
                (uri, upstream_uri, args)
            }
        };
        let proxy = start_proxy(args).await?;
        let mut client = TcpStream::connect(("127.0.0.1", proxy.port)).await?;
        let (upload_tx, upload_seen) = oneshot::channel();
        let (download_tx, download_seen) = oneshot::channel();
        let round_trip = async {
            let upstream = async {
                let (mut io, _) = origin.accept().await?;
                let head = read_http_head(&mut io).await?;
                assert!(head.starts_with(&format!("POST {expected_upstream_uri} HTTP/1.1\r\n")), "{route}: {head}");
                assert_eq!(read_exact_bytes(&mut io, 3).await?, b"up!");
                upload_tx
                    .send(())
                    .map_err(|_| io::Error::other("client did not wait for the upload prefix"))?;
                let rest = read_exact_bytes(&mut io, BULK_TUNNEL_BYTES).await?;
                assert!(rest.iter().all(|&byte| byte == 7), "{route}: upload bytes changed");
                io.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\ndown!",
                        BULK_TUNNEL_BYTES + 5
                    )
                    .as_bytes(),
                )
                .await?;
                download_seen.await.map_err(io::Error::other)?;
                io.write_all(&vec![9; BULK_TUNNEL_BYTES]).await
            };
            let client = async {
                // alice:fixture is the test proxy's own account, not an upstream credential.
                client.write_all(format!("POST {uri} HTTP/1.1\r\nHost: localhost\r\nProxy-Authorization: Basic {auth}\r\nContent-Length: {}\r\n\r\nup!", BULK_TUNNEL_BYTES + 3).as_bytes()).await?;
                upload_seen.await.map_err(io::Error::other)?;
                client.write_all(&vec![7; BULK_TUNNEL_BYTES]).await?;
                assert_ok(&read_http_head(&mut client).await?)?;
                assert_eq!(read_exact_bytes(&mut client, 5).await?, b"down!");
                download_tx
                    .send(())
                    .map_err(|_| io::Error::other("origin did not wait for the download prefix"))?;
                let rest = read_exact_bytes(&mut client, BULK_TUNNEL_BYTES).await?;
                assert!(rest.iter().all(|&byte| byte == 9), "{route}: download bytes changed");
                Ok::<_, io::Error>(())
            };
            tokio::try_join!(upstream, client).map(|_| ())
        };
        timeout_step("ordinary HTTP upload/download prefix and bulk tail", round_trip)
            .await
            .map_err(|error| io::Error::new(error.kind(), format!("{route}: {error}")))?;
        drop(client);
        proxy.shutdown().await?;
    }
    remove_temp_dir(dir)?;
    Ok(())
}
