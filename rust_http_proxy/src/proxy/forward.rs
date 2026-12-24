use std::{
    io::{self, ErrorKind},
    net::SocketAddr,
    sync::Arc,
};

use crate::{
    METRICS,
    address::{Address, host_addr},
    axum_handler,
    config::ForwardBypassConfig,
    forward_proxy_client::{Http1TargetForm, Route},
    traffic_shaping::{Direction, RateLimit, ShapedBody, SocketUserLimit},
};
use {io_x::CounterIO, prom_label::LabelImpl};

use axum::extract::Request;
use http::{header::HOST, header::HeaderValue};
use http_body_util::{BodyExt, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::{Method, Response, body::Bytes, http};
use hyper_util::rt::TokioIo;
use log::{debug, info, warn};

use super::connect::bypass_endpoint;
use super::handler::{InterceptResultAdapter, ProxyHandler};
use super::http::{
    boxed_io_body, build_authenticate_resp, first_forwarded_for, get_client_ip, invalid_connect_target,
    is_schema_secure, is_websocket_upgrade, origin_form, text_response,
};
use super::labels::AccessLabel;
use super::padding::connect_established;
use super::parent_connect::{ParentTunnelError, open_parent_tunnel};
use super::tunnel::{
    DEFAULT_TUNNEL_BUF_SIZE, dial_direct_tunnel, promote_websocket_upgrade, tunnel, tunnel_download_buf_size,
};

impl ProxyHandler {
    pub(super) async fn handle_forward_proxy(
        &self, req: Request<Incoming>, client_socket_addr: SocketAddr,
    ) -> Result<InterceptResultAdapter, io::Error> {
        let username =
            match axum_handler::check_auth(req.headers(), http::header::PROXY_AUTHORIZATION, &self.config.basic_auth) {
                Ok(username) => username,
                Err(e) => {
                    warn!("auth check from {} error: {}", { client_socket_addr }, e);
                    return if self.config.never_ask_for_auth {
                        Err(io::Error::new(ErrorKind::PermissionDenied, "wrong basic auth, closing socket..."))
                    } else {
                        Ok(InterceptResultAdapter::Return(build_authenticate_resp(true)))
                    };
                }
            };
        let limit = username
            .as_ref()
            .and_then(|name| self.config.proxy_user_limits.get(name));
        let connect_target = if req.method() == Method::CONNECT {
            if !matches!(req.version(), http::Version::HTTP_11 | http::Version::HTTP_2) {
                return Ok(InterceptResultAdapter::Return(text_response(
                    http::StatusCode::HTTP_VERSION_NOT_SUPPORTED,
                    "CONNECT is only supported over HTTP/1.1 and HTTP/2",
                )));
            }
            let Some(target) = host_addr(req.uri()) else {
                return Ok(InterceptResultAdapter::Return(invalid_connect_target(req.uri())));
            };
            if let Some(limit) = limit {
                let Some(socket_limit) = req.extensions().get::<SocketUserLimit>() else {
                    return Ok(InterceptResultAdapter::Return(text_response(
                        http::StatusCode::NOT_IMPLEMENTED,
                        "CONNECT account rate limiting requires TCP connection context",
                    )));
                };
                // The first authenticated rule wins for the entire client TCP connection.
                socket_limit.bind_first(limit.clone());
            }
            Some(target)
        } else {
            None
        };
        let username = username.unwrap_or_else(|| "unknown".to_owned());
        self.record_forward_request(&req, client_socket_addr, &username);

        let response = if let Some(target) = connect_target {
            if self.mitm_manager.should_mitm(&target.host()) {
                self.mitm_proxy(req, client_socket_addr, username, target)
            } else if let Some(bypass) = self.config.forward_bypass.as_ref() {
                self.tunnel_proxy_bypass(req, client_socket_addr, username, target, bypass)
                    .await
            } else {
                self.tunnel_proxy(req, client_socket_addr, username, target)
            }
        } else {
            self.simple_proxy(req, client_socket_addr, username, limit.cloned())
                .await
        };
        response.map(InterceptResultAdapter::Return)
    }

    fn record_forward_request(&self, req: &Request<Incoming>, client_socket_addr: SocketAddr, username: &str) {
        if let Some(addr) = host_addr(req.uri()) {
            let url = if req.method() == Method::CONNECT {
                format!("https://{}/", req.uri())
            } else {
                req.uri().to_string()
            };
            self.mitm_manager.record_proxy_request(
                get_client_ip(req, client_socket_addr),
                req.method().to_string(),
                url,
                addr.host(),
            );
        }
        info!(
            "{:>29} {:<5} {:^8} {:^7} {:?} {:?} {} {}",
            "https://ip.im/".to_owned() + &client_socket_addr.ip().to_canonical().to_string(),
            client_socket_addr.port(),
            username,
            req.method().as_str(),
            req.uri(),
            req.version(),
            first_forwarded_for(req.headers())
                .map(|first_ip| format!("X-Forwarded-For: https://ip.im/{first_ip}"))
                .unwrap_or_default(),
            match &self.config.forward_bypass {
                Some(bypass) => format!("bypass: {bypass}"),
                None => "".to_owned(),
            }
        );
    }

    /// 处理 WebSocket 升级请求（正向代理场景）
    async fn handle_websocket_upgrade_forward(
        &self, mut req: Request<Incoming>, traffic_label: AccessLabel, ipv6_first: Option<bool>,
        target_form: Http1TargetForm, limit: Option<Arc<RateLimit>>,
    ) -> Result<Response<BoxBody<Bytes, io::Error>>, io::Error> {
        debug!("[forward] WebSocket upgrade request to {}", traffic_label.target);

        let socket_limit = if limit.is_some() {
            let Some(socket_limit) = req.extensions_mut().remove::<SocketUserLimit>() else {
                return Ok(text_response(
                    http::StatusCode::NOT_IMPLEMENTED,
                    "WebSocket account rate limiting requires TCP connection context",
                ));
            };
            Some(socket_limit)
        } else {
            None
        };

        // 在消费 request 之前先获取客户端的 upgrade future
        let client_upgrade = hyper::upgrade::on(&mut req);

        let mut upstream_response = self
            .forward_proxy_client
            .send_upgrade_request(
                req.map(|body| ShapedBody::new(body, limit.clone(), Direction::Upload)),
                &traffic_label,
                Route::Direct { ipv6_first },
                target_form,
            )
            .await?;

        if !promote_websocket_upgrade(&mut upstream_response, client_upgrade, None, "forward", DEFAULT_TUNNEL_BUF_SIZE)
        {
            warn!("[forward] WebSocket upgrade failed, upstream returned: {}", upstream_response.status());
            return Err(io::Error::other(format!("WebSocket upgrade failed: {}", upstream_response.status())));
        }

        // Bind only after a successful upstream upgrade, before the client-facing 101 is written.
        if let (Some(socket_limit), Some(limit)) = (socket_limit, limit) {
            socket_limit.bind_first(limit);
        }
        info!("[forward] WebSocket upgrade successful, status: {}", upstream_response.status());
        Ok(upstream_response.map(boxed_io_body))
    }

    /// 代理普通请求
    /// HTTP/1.1 GET/POST/PUT/DELETE/HEAD
    /// 配置了 forward_bypass 时请求保持 absolute-form，直接发给父代理。
    async fn simple_proxy(
        &self, mut req: Request<Incoming>, client_socket_addr: SocketAddr, username: String,
        limit: Option<Arc<RateLimit>>,
    ) -> Result<Response<BoxBody<Bytes, io::Error>>, io::Error> {
        // 先检测是否是 WebSocket 升级请求（在 request 被消费之前）
        let is_websocket = is_websocket_upgrade(&req);
        let bypass = self.config.forward_bypass.as_ref();
        let (access_label, ipv6_first) = match bypass {
            Some(bypass) => {
                prepare_bypass_http_req(&mut req, bypass)?;
                let label =
                    AccessLabel::new(client_socket_addr, bypass_endpoint(bypass), username, Some(bypass.is_https));
                (label, bypass.ipv6_first)
            }
            None => {
                let addr = host_addr(req.uri()).ok_or_else(|| {
                    io::Error::new(ErrorKind::InvalidData, format!("URI missing host: {}", req.uri()))
                })?;
                mod_http1_proxy_req(&mut req)?;
                (AccessLabel::new(client_socket_addr, addr.to_string(), username, None), self.config.ipv6_first)
            }
        };

        if is_websocket {
            let target_form = if bypass.is_some() {
                Http1TargetForm::AbsoluteForm
            } else {
                Http1TargetForm::OriginForm
            };
            info!(
                "[{}] WebSocket upgrade request: {:^35} ==> {} {:?}",
                if bypass.is_some() { "forward_bypass" } else { "forward" },
                client_socket_addr.to_string(),
                req.method(),
                req.uri(),
            );
            return self
                .handle_websocket_upgrade_forward(req, access_label, ipv6_first, target_form, limit)
                .await;
        }

        let req = req.map(|body| ShapedBody::new(body, limit.clone(), Direction::Upload));
        let result = if bypass.is_some() {
            debug!("bypass {:?} {} {}", req.version(), req.method(), req.uri());
            self.forward_proxy_client
                .send_forward_proxy_request(req, &access_label, ipv6_first)
                .await
        } else {
            self.forward_proxy_client
                .send_request(req, &access_label, Route::Direct { ipv6_first })
                .await
        };
        if let (Some(_), Err(e)) = (bypass, &result) {
            warn!("[forward_bypass simple_proxy error] [{}]: [{}] {} ", access_label, e.kind(), e);
        }
        result.map(|resp| match limit {
            Some(limit) if limit.applies(Direction::Download) => {
                resp.map(|body| ShapedBody::new(body, Some(limit), Direction::Download).boxed())
            }
            _ => resp.map(boxed_io_body),
        })
    }

    async fn tunnel_proxy_bypass(
        &self, req: Request<Incoming>, client_socket_addr: SocketAddr, username: String, addr: Address,
        forward_bypass_config: &ForwardBypassConfig,
    ) -> Result<Response<BoxBody<Bytes, io::Error>>, io::Error> {
        let access_label = AccessLabel::new(
            client_socket_addr,
            bypass_endpoint(forward_bypass_config),
            username,
            Some(forward_bypass_config.is_https),
        );
        let access_tag = access_label.to_string();
        let download_buf_size = tunnel_download_buf_size(&self.config, &req, client_socket_addr.ip());
        let client_ip = get_client_ip(&req, client_socket_addr);
        // 握手字节也计入流量，所以在写 CONNECT 之前包 CounterIO。
        let counted = |stream| CounterIO::new(stream, METRICS.proxy_traffic.clone(), LabelImpl::new(access_label));
        let dst_stream =
            match open_parent_tunnel(forward_bypass_config, &addr.to_string(), &client_ip, true, counted).await {
                Ok(stream) => stream,
                Err(ParentTunnelError::Dial(e)) => {
                    warn!("[forward_bypass tunnel establish error] [{}]: [{}] {} ", access_tag, e.kind(), e);
                    return Ok(text_response(http::StatusCode::BAD_GATEWAY, "Failed to connect to bypass server"));
                }
                Err(ParentTunnelError::Tls(e)) if e.kind() == ErrorKind::InvalidInput => return Err(e),
                Err(ParentTunnelError::Tls(_)) => {
                    return Ok(text_response(
                        http::StatusCode::BAD_GATEWAY,
                        "Failed to establish TLS connection to bypass server",
                    ));
                }
                Err(ParentTunnelError::Handshake(e)) => {
                    warn!("[forward_bypass unexpected response] [{}]: {}", access_tag, e);
                    return Err(e);
                }
            };

        tokio::task::spawn(async move {
            match hyper::upgrade::on(req).await {
                Ok(src_upgraded) => {
                    if let Err(e) = tunnel(TokioIo::new(src_upgraded), dst_stream, download_buf_size).await {
                        warn!("[forward_bypass tunnel io error] [{}]: [{}] {} ", access_tag, e.kind(), e);
                    }
                }
                Err(e) => warn!("[forward_bypass upgrade error] [{}]: {}", access_tag, e),
            }
        });
        Ok(connect_established())
    }

    /// 转发 HTTP/1.1 或 HTTP/2 CONNECT 隧道。
    fn tunnel_proxy(
        &self, req: Request<Incoming>, client_socket_addr: SocketAddr, username: String, addr: Address,
    ) -> Result<Response<BoxBody<Bytes, io::Error>>, io::Error> {
        // Received an HTTP request like:
        // ```
        // CONNECT www.domain.com:443 HTTP/1.1
        // Host: www.domain.com:443
        // Proxy-Connection: Keep-Alive
        // ```
        //
        // When HTTP method is CONNECT we should return an empty body
        // then we can eventually upgrade the connection and talk a new protocol.
        //
        // Note: only after client received an empty body with STATUS_OK can the
        // connection be upgraded, so we can't return a response inside
        // `on_upgrade` future.
        let ipv6_first = self.config.ipv6_first;
        let download_buf_size = tunnel_download_buf_size(&self.config, &req, client_socket_addr.ip());
        tokio::task::spawn(async move {
            match hyper::upgrade::on(req).await {
                Ok(src_upgraded) => {
                    let access_label = AccessLabel::new(client_socket_addr, addr.to_string(), username, None);
                    let access_tag = access_label.to_string();
                    // if the DST server did not respond the FIN(shutdown) from the SRC client, then you will see a pair of FIN-WAIT-2 and CLOSE_WAIT in the proxy server
                    // which two socketAddrs are in the true path.
                    // use this command to check:
                    // netstat -ntp|grep -E "CLOSE_WAIT|FIN_WAIT"|sort
                    // The DST server should answer for this problem, becasue it ignores the FIN
                    // Dont worry, after the FIN_WAIT_2 timeout, the CLOSE_WAIT connection will close.
                    match dial_direct_tunnel("tunnel", access_label, client_socket_addr, ipv6_first).await {
                        Ok(dst_stream) => {
                            if let Err(e) = tunnel(TokioIo::new(src_upgraded), dst_stream, download_buf_size).await {
                                warn!("[tunnel io error] [{}]: [{}] {} ", access_tag, e.kind(), e);
                            }
                        }
                        Err(e) => warn!("[tunnel establish error] [{}]: [{}] {} ", access_tag, e.kind(), e),
                    }
                }
                Err(e) => warn!("upgrade error: {e}"),
            }
        });
        Ok(connect_established())
    }
}

/// 交给父代理的普通请求：换上父代理凭据，按 RFC 9112/7230 将 Host 对齐为目标源站。
fn prepare_bypass_http_req<B>(req: &mut Request<B>, bypass: &ForwardBypassConfig) -> io::Result<()> {
    req.headers_mut().remove(http::header::PROXY_AUTHORIZATION);
    if let Some(credentials) = bypass.proxy_authorization() {
        let value = HeaderValue::from_str(&credentials).map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
        req.headers_mut().insert(http::header::PROXY_AUTHORIZATION, value);
    }
    set_target_host_header(req)
}

fn mod_http1_proxy_req<B>(req: &mut Request<B>) -> io::Result<()> {
    // 删除代理特有的请求头
    req.headers_mut().remove(http::header::PROXY_AUTHORIZATION.to_string());
    req.headers_mut().remove("Proxy-Connection");
    set_target_host_header(req)?;
    // change absoulte uri to relative uri
    origin_form(req.uri_mut());
    Ok(())
}

fn set_target_host_header<B>(req: &mut Request<B>) -> io::Result<()> {
    let uri = req.uri();
    let hostname = uri
        .host()
        .ok_or(io::Error::new(ErrorKind::InvalidData, "host is absent in HTTP/1.1"))?;
    let host_header = if let Some(port) = match (uri.port().map(|p| p.as_u16()), is_schema_secure(uri)) {
        (Some(443), true) => None,
        (Some(80), false) => None,
        _ => uri.port(),
    } {
        let s = format!("{hostname}:{port}");
        HeaderValue::from_str(&s)
    } else {
        HeaderValue::from_str(hostname)
    }
    .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
    let origin = req.headers_mut().insert(HOST, host_header.clone());
    if Some(&host_header) != origin.as_ref() {
        info!("change host header: {origin:?} -> {host_header:?}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tunnels_reject_unsupported_connect_version_and_missing_socket_limit() -> Result<(), crate::DynError> {
        use crate::{
            config::{Param, load_config},
            e2e_test_support::{read_http_head, remove_temp_dir, unique_temp_dir},
            mitm_manager::MitmManager,
        };
        use base64::{Engine, engine::general_purpose::STANDARD};
        use clap::Parser;
        use hyper::{server::conn::http1, service::service_fn};
        use tokio::io::AsyncWriteExt;

        let dir = unique_temp_dir("rust_http_proxy_connect_rejections")?;
        let config = load_config(Param::parse_from([
            "rust_http_proxy",
            "--users=alice:fixture",
            "--proxy-user-rate-limit=alice=download:20000000",
        ]))?;
        let manager = MitmManager::open(dir.join("mitm.sqlite3"), false, &[], false, 100, 1024)?;
        let handler = ProxyHandler::new(Arc::new(config), manager, tokio::sync::broadcast::channel(1).0)?;
        let peer = "127.0.0.1:12345".parse()?;
        let auth = STANDARD.encode("alice:fixture");
        for (request, expected) in [
            ("CONNECT 127.0.0.1:80 HTTP/1.0\r\n", "505"),
            ("CONNECT 127.0.0.1:80 HTTP/1.1\r\n", "501"),
            ("GET http://127.0.0.1:80/ws HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n", "501"),
        ] {
            let (mut client, server) = tokio::io::duplex(4096);
            // Invoke the handler through Hyper without the listener's socket-limit extension.
            let serve = async {
                http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(server),
                        service_fn(|req| async {
                            match handler.handle(req, peer).await? {
                                InterceptResultAdapter::Return(response) => Ok(response),
                                _ => Err(io::Error::other("expected tunnel rejection response")),
                            }
                        }),
                    )
                    .await?;
                Ok::<_, crate::DynError>(())
            };
            let request = async {
                client.write_all(format!("{request}Host: 127.0.0.1:80\r\nProxy-Authorization: Basic {auth}\r\nConnection: close\r\n\r\n").as_bytes()).await?;
                let head = read_http_head(&mut client).await?;
                assert_eq!(head.split_whitespace().nth(1), Some(expected), "{head}");
                Ok::<_, crate::DynError>(())
            };
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                tokio::try_join!(serve, request)?;
                Ok::<_, crate::DynError>(())
            })
            .await??;
        }
        drop(handler);
        // The SQLite worker closes its file asynchronously when the manager is dropped.
        for _ in 0..20 {
            match remove_temp_dir(&dir) {
                Err(error) if cfg!(windows) && error.raw_os_error() == Some(32) => {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                result => return Ok(result?),
            }
        }
        remove_temp_dir(dir)?;
        Ok(())
    }

    #[test]
    fn security_parent_requests_never_keep_client_proxy_credentials() -> Result<(), crate::DynError> {
        for parent_user in [None, Some("parent-user".to_owned())] {
            let bypass = ForwardBypassConfig {
                host: "parent.example".to_owned(),
                port: 3128,
                is_https: false,
                username: parent_user,
                password: Some("parent-password".to_owned()),
                ipv6_first: None,
            };
            let mut req = Request::builder()
                .uri("http://origin.example/item?q=1")
                .header(http::header::PROXY_AUTHORIZATION, "Basic client-secret")
                .header(http::header::AUTHORIZATION, "Bearer origin-token")
                .body(())?;
            req.headers_mut()
                .append(http::header::PROXY_AUTHORIZATION, HeaderValue::from_static("Basic second-secret"));
            prepare_bypass_http_req(&mut req, &bypass)?;
            let expected = bypass.proxy_authorization();
            assert_eq!(
                req.headers()
                    .get(http::header::PROXY_AUTHORIZATION)
                    .and_then(|v| v.to_str().ok()),
                expected.as_deref()
            );
            assert_eq!(
                req.headers().get_all(http::header::PROXY_AUTHORIZATION).iter().count(),
                usize::from(expected.is_some())
            );
            assert_eq!(req.headers().get(http::header::AUTHORIZATION).unwrap(), "Bearer origin-token");
            assert_eq!(req.headers().get(HOST).and_then(|v| v.to_str().ok()), Some("origin.example"));
            assert_eq!(req.uri().to_string(), "http://origin.example/item?q=1");
        }
        Ok(())
    }

    #[test]
    fn bypass_http_request_derives_target_host_and_keeps_absolute_form() -> Result<(), crate::DynError> {
        let bypass = ForwardBypassConfig {
            host: "parent.example".to_owned(),
            port: 3128,
            is_https: false,
            username: None,
            password: None,
            ipv6_first: None,
        };
        for (uri, expected_host) in [
            ("http://origin.example/a?b=1", "origin.example"),
            ("http://origin.example:80/a", "origin.example"),
            ("http://origin.example:8080/a", "origin.example:8080"),
            ("ws://origin.example:80/ws", "origin.example"),
            ("http://[::1]:8080/a", "[::1]:8080"),
        ] {
            let mut req = Request::builder().uri(uri).header(HOST, "spoofed.invalid").body(())?;
            prepare_bypass_http_req(&mut req, &bypass)?;
            assert_eq!(req.headers().get(HOST).and_then(|v| v.to_str().ok()), Some(expected_host), "uri {uri}");
            assert_eq!(req.uri().to_string(), uri, "uri {uri}");
        }
        Ok(())
    }

    fn rewritten(uri: &str) -> Result<Request<()>, crate::DynError> {
        let mut req = Request::builder()
            .uri(uri)
            .header(http::header::PROXY_AUTHORIZATION, "Basic abc")
            .header("Proxy-Connection", "keep-alive")
            .header(HOST, "client-supplied.invalid")
            .body(())?;
        mod_http1_proxy_req(&mut req)?;
        Ok(req)
    }

    #[test]
    fn http1_proxy_request_derives_host_and_omits_default_port() -> Result<(), crate::DynError> {
        for (uri, host, path) in [
            ("http://example.com/a?b", "example.com", "/a?b"),
            ("http://example.com:80/a", "example.com", "/a"),
            ("http://example.com:8080/a", "example.com:8080", "/a"),
            ("https://example.com:443/", "example.com", "/"),
            ("https://example.com:80/", "example.com:80", "/"),
            ("ws://example.com:80/ws", "example.com", "/ws"),
            ("wss://example.com:443/ws", "example.com", "/ws"),
            ("http://[::1]:8080/a", "[::1]:8080", "/a"),
        ] {
            let req = rewritten(uri)?;
            assert_eq!(req.headers().get(HOST).and_then(|v| v.to_str().ok()), Some(host), "uri {uri}");
            assert_eq!(req.uri().to_string(), path, "uri {uri}");
        }
        Ok(())
    }

    #[test]
    fn http1_proxy_request_strips_proxy_headers() -> Result<(), crate::DynError> {
        let req = rewritten("http://example.com/")?;
        assert!(!req.headers().contains_key(http::header::PROXY_AUTHORIZATION));
        assert!(!req.headers().contains_key("proxy-connection"));
        Ok(())
    }
}
