use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::{Router, extract::ConnectInfo, response::IntoResponse};
use axum_bootstrap::{InterceptResult, ReqInterceptor};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::{
    conn::auto,
    graceful::{GracefulShutdown, Watcher},
};
use io_x::TimeoutIO;
use log::{debug, info, warn};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::broadcast::Receiver;
use tokio::time::{Instant, interval_at, timeout};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        crypto::{CryptoProvider, aws_lc_rs},
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};
use tower::ServiceExt;

use crate::{
    IDLE_TIMEOUT, ProxyInterceptor,
    config::Config,
    traffic_shaping::{ShapedIo, SocketUserLimit},
};

const CERT_REFRESH: Duration = Duration::from_secs(24 * 60 * 60);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

// axum-bootstrap does not expose the accepted TCP stream. Wrap it before TLS so,
// once bound by CONNECT or a forward WebSocket upgrade, the account limiter applies to the whole socket.
pub(crate) async fn serve(
    port: u16, router: Router, interceptor: ProxyInterceptor, config: &Config, mut shutdown: Receiver<()>,
) -> io::Result<()> {
    let addr = SocketAddr::new(config.host.unwrap_or(Ipv6Addr::UNSPECIFIED.into()), port);
    let mut tls = config.over_tls.then(|| tls_acceptor(config)).transpose()?;
    let listener = bind(addr)?;
    let mut reload = interval_at(Instant::now() + CERT_REFRESH, CERT_REFRESH);
    let graceful = GracefulShutdown::new();
    let user_shaping = !config.proxy_user_limits.is_empty();
    info!("listening on {addr}, use_tls: {}, TCP traffic shaping enabled", config.over_tls);
    loop {
        let (stream, peer) = tokio::select! {
            _ = shutdown.recv() => break,
            _ = reload.tick(), if config.over_tls => {
                match tls_acceptor(config) {
                    Ok(new) => {
                        tls = Some(new);
                        info!("reloaded TLS configuration on {addr}");
                    }
                    Err(err) => warn!("TLS reload failed on {addr}; keeping previous certificate: {err}"),
                }
                continue;
            }
            result = listener.accept() => match result {
                Ok(connection) => connection,
                Err(err) => { warn!("accept error on {addr}: {err}"); continue; }
            },
        };
        let ip_limit = config.client_ip_limits.get(&peer.ip().to_canonical()).cloned();
        let user_limit = user_shaping.then(SocketUserLimit::default);
        let io = ShapedIo::with_socket_user_limit(ShapedIo::new(stream, ip_limit), user_limit.clone());
        let tls = tls.clone();
        let router = router.clone();
        let interceptor = interceptor.clone();
        let watcher = graceful.watcher();
        let mut connection_shutdown = shutdown.resubscribe();
        tokio::spawn(async move {
            if let Some(tls) = tls {
                let handshake = timeout(IDLE_TIMEOUT, tls.accept(io));
                let result = tokio::select! {
                    result = handshake => result,
                    _ = connection_shutdown.recv() => return,
                };
                match result {
                    Ok(Ok(stream)) => serve_connection(stream, router, interceptor, peer, watcher, user_limit).await,
                    Ok(Err(err)) => debug!("TLS handshake failed from {peer}: {err}"),
                    Err(_) => debug!("TLS handshake timed out from {peer}"),
                }
            } else {
                serve_connection(io, router, interceptor, peer, watcher, user_limit).await;
            }
        });
    }
    drop(listener);
    if timeout(SHUTDOWN_TIMEOUT, graceful.shutdown()).await.is_err() {
        warn!("graceful shutdown timed out on {addr}");
    }
    Ok(())
}

fn bind(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;
    if let SocketAddr::V6(addr) = addr {
        socket.set_only_v6(!addr.ip().is_unspecified())?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

fn tls_acceptor(config: &Config) -> io::Result<TlsAcceptor> {
    let certs = CertificateDer::pem_file_iter(&config.cert)
        .and_then(|certs| certs.collect::<Result<Vec<_>, _>>())
        .map_err(|err| io::Error::other(format!("failed to load TLS certificate {}: {err}", config.cert)))?;
    let key = PrivateKeyDer::from_pem_file(&config.key)
        .map_err(|err| io::Error::other(format!("failed to load TLS private key: {err}")))?;
    let provider = CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(aws_lc_rs::default_provider()));
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(io::Error::other)?;
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server)))
}

async fn serve_connection(
    io: impl AsyncRead + AsyncWrite + Send + 'static, router: Router, interceptor: ProxyInterceptor, peer: SocketAddr,
    watcher: Watcher, user_limit: Option<SocketUserLimit>,
) {
    let service = service_fn(move |mut request: http::Request<Incoming>| {
        if let Some(limit) = &user_limit
            && (request.method() == http::Method::CONNECT || request.headers().contains_key(http::header::UPGRADE))
        {
            request.extensions_mut().insert(limit.clone());
        }
        let interceptor = interceptor.clone();
        let router = router.clone();
        async move {
            match interceptor.intercept(request, peer).await {
                InterceptResult::Return(response) => Ok(response),
                InterceptResult::Error(error) => Ok(error.into_response()),
                InterceptResult::Drop => Err(io::Error::other("Request dropped by interceptor")),
                InterceptResult::Continue(mut request) => {
                    request.extensions_mut().insert(ConnectInfo(peer));
                    Ok(router.oneshot(request).await.unwrap_or_else(|never| match never {}))
                }
            }
        }
    });
    let io = TokioIo::new(Box::pin(TimeoutIO::new(io, IDLE_TIMEOUT)));
    let server = auto::Builder::new(TokioExecutor::new());
    if let Err(err) = watcher.watch(server.serve_connection_with_upgrades(io, service)).await {
        debug!("HTTP connection error from {peer}: {err:?}");
    }
}
