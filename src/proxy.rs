use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use http::{
    header, HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri,
};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::audit::AuditLogger;
use crate::blind::{BlindEngine, OutboundAction, StreamScrubber};
use crate::ca::VeilCa;
use crate::config::{strip_port, VeilConfig};

type BoxBody = UnsyncBoxBody<Bytes, hyper::Error>;

fn full_body(bytes: Bytes) -> BoxBody {
    Full::new(bytes)
        .map_err(|never| match never {})
        .boxed_unsync()
}

/// Zero-buffering streaming body that scrubs echoed secrets across chunk boundaries
/// (used for Server-Sent Events / `text/event-stream` and streaming AI completions).
struct StreamScrubBody {
    inner: Incoming,
    scrubber: StreamScrubber,
    audit: AuditLogger,
    host: String,
    flushed: bool,
    scrubbed_names: Vec<String>,
}

impl Body for StreamScrubBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        if self.flushed {
            return Poll::Ready(None);
        }
        loop {
            match Pin::new(&mut self.inner).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    if let Some(chunk) = frame.data_ref() {
                        let (clean, names) = self.scrubber.push(chunk);
                        for n in names {
                            if !self.scrubbed_names.contains(&n) {
                                self.audit.record(
                                    "response_scrubbed",
                                    Some(&self.host),
                                    Some(&n),
                                    Some("streamed secret replaced with placeholder"),
                                    false,
                                );
                                self.scrubbed_names.push(n);
                            }
                        }
                        if clean.is_empty() {
                            // Partial secret prefix buffered — pull the next chunk immediately.
                            continue;
                        }
                        return Poll::Ready(Some(Ok(Frame::data(Bytes::from(clean)))));
                    }
                    return Poll::Ready(Some(Ok(frame)));
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(e))),
                Poll::Ready(None) => {
                    self.flushed = true;
                    let (tail, names) = self.scrubber.finish();
                    for n in names {
                        if !self.scrubbed_names.contains(&n) {
                            self.audit.record(
                                "response_scrubbed",
                                Some(&self.host),
                                Some(&n),
                                Some("streamed secret replaced with placeholder"),
                                false,
                            );
                            self.scrubbed_names.push(n);
                        }
                    }
                    if !tail.is_empty() {
                        return Poll::Ready(Some(Ok(Frame::data(Bytes::from(tail)))));
                    }
                    return Poll::Ready(None);
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

pub struct ProxyOptions {
    pub config: VeilConfig,
    pub blind: BlindEngine,
    pub audit: AuditLogger,
    pub ca: Arc<VeilCa>,
    /// Optional hostname -> socket address overrides (used by `veil demo` and tests).
    pub host_overrides: HashMap<String, SocketAddr>,
    /// Extra trusted root certs for upstream TLS (used by `veil demo` and tests).
    pub extra_roots: Vec<CertificateDer<'static>>,
    /// Optional explicit listen address (`127.0.0.1:0` if None).
    pub bind_addr: Option<SocketAddr>,
}

type H2Sender = hyper::client::conn::http2::SendRequest<Full<Bytes>>;
struct ProxyState {
    http_connector: TlsConnector,
    h2_pool: tokio::sync::Mutex<HashMap<(String, u16), H2Sender>>,
    deadline: Duration,
    config: VeilConfig,
    credentials: tokio::sync::Mutex<(BlindEngine, std::time::Instant)>,
    audit: AuditLogger,
    ca: Arc<VeilCa>,
    host_overrides: HashMap<String, SocketAddr>,
    tls_connector: TlsConnector,
    proxy_addr: SocketAddr,
}

impl ProxyState {
    async fn credentials(&self) -> Result<BlindEngine> {
        let mut snapshot = self.credentials.lock().await;
        let seconds = self.config.egress.vault_refresh_secs;
        if seconds != 0
            && snapshot.1.elapsed() >= Duration::from_secs(seconds)
            && snapshot.0.secrets().iter().any(|s| s.source == "vault")
        {
            let previous = snapshot.0.clone();
            let updated =
                tokio::task::spawn_blocking(move || previous.refresh_vault(crate::vault::get))
                    .await??;
            *snapshot = (updated, std::time::Instant::now());
        }
        Ok(snapshot.0.clone())
    }
}
pub struct VeilProxy {
    addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl VeilProxy {
    pub async fn start(opts: ProxyOptions) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for der in opts.extra_roots {
            roots
                .add(der)
                .context("failed to add extra upstream root cert")?;
        }

        let client_cfg = ClientConfig::builder_with_provider(crate::ca::tls_provider())
            .with_safe_default_protocol_versions()
            .context("failed to set TLS protocol versions")?
            .with_root_certificates(roots)
            .with_no_client_auth();

        let bind_to = opts
            .bind_addr
            .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));
        let listener = TcpListener::bind(bind_to)
            .await
            .with_context(|| format!("failed to bind veil proxy on {bind_to}"))?;
        let addr = listener.local_addr()?;

        let permits = Arc::new(tokio::sync::Semaphore::new(
            opts.config.egress.max_connections,
        ));
        let mut http_cfg = client_cfg.clone();
        http_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let state = Arc::new(ProxyState {
            http_connector: TlsConnector::from(Arc::new(http_cfg)),
            h2_pool: Default::default(),
            deadline: Duration::from_secs(opts.config.egress.timeout_secs),
            config: opts.config,
            credentials: tokio::sync::Mutex::new((opts.blind, std::time::Instant::now())),
            audit: opts.audit,
            ca: opts.ca,
            host_overrides: opts.host_overrides,
            tls_connector: TlsConnector::from(Arc::new(client_cfg)),
            proxy_addr: addr,
        });
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, _peer)) => {
                                let Ok(permit)=permits.clone().try_acquire_owned() else{drop(stream);continue};
                                let st = Arc::clone(&state);
                                tokio::spawn(async move {
                                    let _permit=permit;
                                    let _ = handle_client_conn(stream, st).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(Self {
            addr,
            shutdown_tx: Some(shutdown_tx),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for VeilProxy {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn handle_client_conn(mut stream: TcpStream, state: Arc<ProxyState>) -> Result<()> {
    let mut peek_buf = [0u8; 4096];
    let n = timeout(state.deadline, stream.peek(&mut peek_buf)).await??;
    if n == 0 {
        return Ok(());
    }
    let preview = String::from_utf8_lossy(&peek_buf[..n]);
    if preview.starts_with("CONNECT ") {
        let mut req_bytes = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let read = timeout(state.deadline, stream.read(&mut tmp)).await??;
            if read == 0 {
                return Ok(());
            }
            req_bytes.extend_from_slice(&tmp[..read]);
            if req_bytes.len() > 16384 {
                return Err(anyhow!("oversized CONNECT header"));
            }
            if req_bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let header_str = String::from_utf8_lossy(&req_bytes);
        let first_line = header_str.lines().next().unwrap_or("");
        let authority = first_line.split_whitespace().nth(1).unwrap_or("");
        let (host, port) = parse_host_port(authority, 443)?;

        if is_self_proxy(&host, port, state.proxy_addr) {
            state.audit.record(
                "request_blocked",
                Some(&host),
                None,
                Some("self-proxy-blocked"),
                true,
            );
            let msg = "veil blocked connection to its own proxy port\n";
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nX-Veil-Blocked: self-proxy-blocked\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                msg.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            return Ok(());
        }

        if !state.config.is_host_allowed(&host) {
            state.audit.record(
                "request_blocked",
                Some(&host),
                None,
                Some("domain-not-allowed"),
                true,
            );
            let msg = format!(
                "veil blocked outbound connection to '{host}': domain is not in egress allowlist\n"
            );
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nX-Veil-Blocked: domain-not-allowed\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                msg.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            return Ok(());
        }

        // TLS passthrough for explicitly pinned / HTTP/2 IDE backends (no MITM).
        if state.config.is_passthrough_host(&host) {
            if !state.config.egress.allow_uninspected_streams {
                state.audit.record(
                    "request_blocked",
                    Some(&host),
                    None,
                    Some("uninspected TLS disabled"),
                    true,
                );
                stream
                    .write_all(
                        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await?;
                return Ok(());
            }
            let connect_fut = connect_upstream(&state, &host, port);
            let mut upstream = match timeout(state.deadline, connect_fut).await {
                Ok(Ok(s)) => s,
                _ => {
                    let msg = format!("veil passthrough connect to {host}:{port} failed\n");
                    let resp = format!(
                        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                        msg.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return Ok(());
                }
            };
            state.audit.record(
                "request_allowed",
                Some(&host),
                None,
                Some("tls-passthrough"),
                false,
            );
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
            return Ok(());
        }

        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;

        let mut server_cfg = state.ca.server_config_for_host(&host)?;
        Arc::make_mut(&mut server_cfg).alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(server_cfg);
        let tls_stream = match timeout(state.deadline, acceptor.accept(stream)).await? {
            Ok(s) => s,
            Err(e) => {
                state.audit.record(
                    "tls_handshake_failed",
                    Some(&host),
                    None,
                    Some(&e.to_string()),
                    false,
                );
                return Ok(());
            }
        };

        let h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
        let host_arc = Arc::new(host);
        let io = TokioIo::new(tls_stream);
        let svc = service_fn(move |req: Request<Incoming>| {
            let st = Arc::clone(&state);
            let h = Arc::clone(&host_arc);
            async move { Ok::<_, Infallible>(forward_http(req, &h, port, true, st).await) }
        });
        if h2 {
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .max_concurrent_streams(16)
                .serve_connection(io, svc)
                .await;
            return Ok(());
        }
        // Enable upgrades so WebSocket `101 Switching Protocols` works over MITM TLS.
        let _ = server_http1::Builder::new()
            .serve_connection(io, svc)
            .with_upgrades()
            .await;
        return Ok(());
    }

    // Plain HTTP proxy request.
    let io = TokioIo::new(stream);
    let svc = service_fn(move |req: Request<Incoming>| {
        let st = Arc::clone(&state);
        async move {
            let (host, port) = match extract_plain_http_target(&req) {
                Ok(t) => t,
                Err(e) => {
                    return Ok::<_, Infallible>(error_response(
                        StatusCode::BAD_REQUEST,
                        "bad-request",
                        &e.to_string(),
                    ))
                }
            };
            if is_self_proxy(&host, port, st.proxy_addr) {
                st.audit.record(
                    "request_blocked",
                    Some(&host),
                    None,
                    Some("self-proxy-blocked"),
                    true,
                );
                return Ok(error_response(
                    StatusCode::FORBIDDEN,
                    "self-proxy-blocked",
                    "veil blocked HTTP request to its own proxy port\n",
                ));
            }
            if !st.config.is_host_allowed(&host) {
                st.audit.record(
                    "request_blocked",
                    Some(&host),
                    None,
                    Some("domain-not-allowed"),
                    true,
                );
                return Ok(error_response(
                    StatusCode::FORBIDDEN,
                    "domain-not-allowed",
                    &format!("veil blocked outbound HTTP request to '{host}': domain is not in egress allowlist\n"),
                ));
            }
            Ok(forward_http(req, &host, port, false, st).await)
        }
    });
    let _ = server_http1::Builder::new()
        .serve_connection(io, svc)
        .with_upgrades()
        .await;
    Ok(())
}

async fn connect_upstream(state: &ProxyState, host: &str, port: u16) -> std::io::Result<TcpStream> {
    if let Some(addr) = state.host_overrides.get(&host.to_ascii_lowercase()) {
        TcpStream::connect(*addr).await
    } else {
        TcpStream::connect((host, port)).await
    }
}

async fn forward_http(
    mut req: Request<Incoming>,
    host: &str,
    port: u16,
    is_tls: bool,
    state: Arc<ProxyState>,
) -> Response<BoxBody> {
    // Recheck on each message, including multiplexed requests after grant expiry.
    if !state.config.is_host_allowed(host) || req.method() == Method::CONNECT {
        state.audit.record(
            "request_blocked",
            Some(host),
            None,
            Some("request not permitted"),
            true,
        );
        return error_response(
            StatusCode::FORBIDDEN,
            "policy-denied",
            "Request denied by policy",
        );
    }
    if is_tls
        && req.uri().authority().is_some_and(|a| {
            !a.host().trim_matches(['[', ']']).eq_ignore_ascii_case(host)
                || a.port_u16().unwrap_or(443) != port
        })
    {
        return error_response(
            StatusCode::MISDIRECTED_REQUEST,
            "authority-mismatch",
            "Use a new tunnel for this host",
        );
    }
    if !state.config.egress.allow_uninspected_streams
        && req
            .headers()
            .get(header::CONTENT_ENCODING)
            .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return error_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "opaque-request",
            "encoded requests disabled by policy",
        );
    }
    // Pin one snapshot through injection and the complete response, including SSE.
    let Ok(blind) = state.credentials().await else {
        state
            .audit
            .record("vault_unavailable", Some(host), None, None, true);
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "vault-unavailable",
            "Cannot refresh vault credentials",
        );
    };
    let ws_upgrade = is_websocket_upgrade(req.headers());
    let method: Method = req.method().clone();
    let is_head = method == Method::HEAD;

    // 1. Inspect URI path + query.
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let clean_path_and_query = match blind.inspect_and_inject(host, path_and_query.as_bytes()) {
        OutboundAction::Block {
            reason,
            secret_name,
        } => {
            state.audit.record(
                audit_event_for_reason(reason),
                Some(host),
                Some(&secret_name),
                Some(&format!("blocked in URI ({reason})")),
                true,
            );
            return blocked_secret_response(host, &secret_name, reason);
        }
        OutboundAction::Forward { data, injected } => {
            for name in injected {
                state.audit.record(
                    "secret_injected",
                    Some(host),
                    Some(&name),
                    Some("uri"),
                    false,
                );
            }
            String::from_utf8_lossy(&data).into_owned()
        }
    };

    // 2. Inspect headers.
    let mut out_headers = HeaderMap::new();
    for (name, value) in req.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        let skip = if ws_upgrade {
            matches!(
                lower.as_str(),
                "proxy-connection" | "proxy-authorization" | "accept-encoding" | "content-length"
            )
        } else {
            is_hop_by_hop(&lower)
                || lower == "accept-encoding"
                || lower == "content-length"
                || lower == "proxy-authorization"
        };
        if skip {
            continue;
        }
        match blind.inspect_and_inject(host, value.as_bytes()) {
            OutboundAction::Block {
                reason,
                secret_name,
            } => {
                state.audit.record(
                    audit_event_for_reason(reason),
                    Some(host),
                    Some(&secret_name),
                    Some(&format!("blocked in header '{lower}' ({reason})")),
                    true,
                );
                return blocked_secret_response(host, &secret_name, reason);
            }
            OutboundAction::Forward { data, injected } => {
                for sname in injected {
                    state.audit.record(
                        "secret_injected",
                        Some(host),
                        Some(&sname),
                        Some(&format!("header:{lower}")),
                        false,
                    );
                }
                if let Ok(hv) = HeaderValue::from_bytes(&data) {
                    out_headers.append(name.clone(), hv);
                }
            }
        }
    }

    // Forward exactly the authority selected by the policy.
    {
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        let host_hdr = if (is_tls && port == 443) || (!is_tls && port == 80) {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        if let Ok(hv) = HeaderValue::from_str(&host_hdr) {
            out_headers.insert(header::HOST, hv);
        }
    }

    // Force identity encoding on standard HTTP requests so echoed secrets cannot hide behind gzip/br/zstd.
    if !ws_upgrade {
        out_headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        out_headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    }

    let uri: Uri = match clean_path_and_query.parse() {
        Ok(u) => u,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid-uri",
                "invalid request URI\n",
            );
        }
    };

    // 3. Handle WebSocket Upgrade bidirectionally (no body buffering, no idle timeout).
    if ws_upgrade {
        if !state.config.egress.allow_uninspected_streams {
            return error_response(
                StatusCode::FORBIDDEN,
                "websocket-disabled",
                "WebSocket streams disabled by policy",
            );
        }
        let client_upgrade = hyper::upgrade::on(&mut req);
        let mut out_req = Request::builder().method(method).uri(uri);
        for (k, v) in out_headers.iter() {
            out_req = out_req.header(k, v);
        }
        let out_req = match out_req.body(Full::new(Bytes::new())) {
            Ok(r) => r,
            Err(e) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "ws-build-error",
                    &format!("failed to build websocket request: {e}\n"),
                );
            }
        };

        state.audit.record(
            "request_allowed",
            Some(host),
            None,
            Some("websocket"),
            false,
        );

        let tcp = match timeout(state.deadline, connect_upstream(&state, host, port)).await {
            Ok(Ok(s)) => s,
            _ => {
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    "upstream-connect-failed",
                    &format!("veil websocket connect to {host}:{port} failed\n"),
                );
            }
        };

        let mut upstream_resp = if is_tls {
            let Ok(sni) = ServerName::try_from(host.to_string()) else {
                return error_response(StatusCode::BAD_GATEWAY, "invalid-sni", "invalid SNI\n");
            };
            let tls = match timeout(state.deadline, state.tls_connector.connect(sni, tcp)).await {
                Ok(Ok(t)) => t,
                _ => {
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        "upstream-tls-failed",
                        "websocket TLS handshake failed\n",
                    );
                }
            };
            match send_http1_with_upgrades(state.deadline, TokioIo::new(tls), out_req).await {
                Ok(r) => r,
                Err(e) => {
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        "upstream-ws-error",
                        &format!("websocket upgrade failed: {e}\n"),
                    );
                }
            }
        } else {
            match send_http1_with_upgrades(state.deadline, TokioIo::new(tcp), out_req).await {
                Ok(r) => r,
                Err(e) => {
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        "upstream-ws-error",
                        &format!("websocket upgrade failed: {e}\n"),
                    );
                }
            }
        };

        let status = upstream_resp.status();
        if status != StatusCode::SWITCHING_PROTOCOLS {
            return checked_response(upstream_resp, false, state, host, blind).await;
        }
        let mut resp_builder = Response::builder().status(status);
        for (k, v) in upstream_resp.headers() {
            let (clean, _) = blind.scrub_response(v.as_bytes());
            if let Ok(hv) = HeaderValue::from_bytes(&clean) {
                resp_builder = resp_builder.header(k, hv);
            }
        }

        {
            let upstream_upgrade = hyper::upgrade::on(&mut upstream_resp);
            tokio::spawn(async move {
                if let Ok((client_io, upstream_io)) =
                    tokio::try_join!(client_upgrade, upstream_upgrade)
                {
                    let mut c = TokioIo::new(client_io);
                    let mut u = TokioIo::new(upstream_io);
                    let _ = tokio::io::copy_bidirectional(&mut c, &mut u).await;
                }
            });
            return resp_builder
                .body(full_body(Bytes::new()))
                .expect("ws 101 response");
        }
    }
    let limit = state.config.egress.max_body_bytes;
    let body_bytes = match timeout(
        state.deadline,
        Limited::new(req.into_body(), limit).collect(),
    )
    .await
    {
        Ok(Ok(body)) => body.to_bytes(),
        Ok(Err(e)) if e.is::<LengthLimitError>() => {
            return error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body-too-large",
                "request exceeds inspection limit",
            )
        }
        Ok(Err(_)) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "body-read-error",
                "invalid request body",
            )
        }
        Err(_) => {
            return error_response(
                StatusCode::REQUEST_TIMEOUT,
                "body-timeout",
                "request body timed out",
            )
        }
    };

    let final_body = match blind.inspect_and_inject(host, &body_bytes) {
        OutboundAction::Block {
            reason,
            secret_name,
        } => {
            state.audit.record(
                audit_event_for_reason(reason),
                Some(host),
                Some(&secret_name),
                Some(&format!("blocked in request body ({reason})")),
                true,
            );
            return blocked_secret_response(host, &secret_name, reason);
        }
        OutboundAction::Forward { data, injected } => {
            for sname in injected {
                state.audit.record(
                    "secret_injected",
                    Some(host),
                    Some(&sname),
                    Some("body"),
                    false,
                );
            }
            Bytes::from(data)
        }
    };

    if !final_body.is_empty() {
        if let Ok(hv) = HeaderValue::from_str(&final_body.len().to_string()) {
            out_headers.insert(header::CONTENT_LENGTH, hv);
        }
    }

    let mut out_req = Request::builder().method(method).uri(uri);
    for (k, v) in out_headers.iter() {
        out_req = out_req.header(k, v);
    }
    let out_req = match out_req.body(Full::new(final_body)) {
        Ok(r) => r,
        Err(e) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "request-build-error",
                &format!("failed to build upstream request: {e}\n"),
            );
        }
    };

    state
        .audit
        .record("request_allowed", Some(host), None, None, false);

    let pool_key = (host.to_ascii_lowercase(), port);
    if is_tls {
        let cached = state
            .h2_pool
            .lock()
            .await
            .get(&pool_key)
            .filter(|s| !s.is_closed())
            .cloned();
        if let Some(sender) = cached {
            return match timeout(state.deadline, send_h2(sender, out_req)).await {
                Ok(Ok(resp)) => checked_response(resp, is_head, state, host, blind).await,
                _ => error_response(
                    StatusCode::BAD_GATEWAY,
                    "upstream-error",
                    "HTTP/2 request failed",
                ),
            };
        }
    }
    // 5. Connect & send upstream request (with timeout on handshake & headers only).
    let tcp = match timeout(state.deadline, connect_upstream(&state, host, port)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                "upstream-connect-failed",
                &format!("veil upstream connect to {host}:{port} failed: {e}\n"),
            );
        }
        Err(_) => {
            return error_response(
                StatusCode::GATEWAY_TIMEOUT,
                "upstream-timeout",
                &format!("veil upstream connect to {host}:{port} timed out\n"),
            );
        }
    };

    let upstream_resp = if is_tls {
        let server_name = match ServerName::try_from(host.to_string()) {
            Ok(sn) => sn,
            Err(_) => {
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    "invalid-sni",
                    "invalid TLS server name\n",
                );
            }
        };
        let tls = match timeout(
            state.deadline,
            state.http_connector.connect(server_name, tcp),
        )
        .await
        {
            Ok(Ok(t)) => t,
            Ok(Err(e)) => {
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    "upstream-tls-failed",
                    &format!("veil upstream TLS to {host} failed: {e}\n"),
                );
            }
            Err(_) => {
                return error_response(
                    StatusCode::GATEWAY_TIMEOUT,
                    "upstream-tls-timeout",
                    &format!("veil upstream TLS handshake to {host} timed out\n"),
                );
            }
        };
        let send = async {
            if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
                return send_http1(TokioIo::new(tls), out_req).await;
            }
            let (sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                    .await?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            {
                let mut pool = state.h2_pool.lock().await;
                pool.retain(|_, s| !s.is_closed());
                if pool.len() < 32 {
                    pool.insert(pool_key, sender.clone());
                }
            }
            send_h2(sender, out_req).await
        };
        match timeout(state.deadline, send).await {
            Ok(r) => r,
            Err(_) => Err(anyhow!("upstream HTTP request timed out")),
        }
    } else {
        match timeout(state.deadline, send_http1(TokioIo::new(tcp), out_req)).await {
            Ok(r) => r,
            Err(_) => Err(anyhow!("upstream HTTP request timed out")),
        }
    };

    let resp = match upstream_resp {
        Ok(r) => r,
        Err(e) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                "upstream-error",
                &format!("veil upstream request to {host} failed: {e}\n"),
            );
        }
    };

    checked_response(resp, is_head, state, host, blind).await
}
async fn checked_response(
    resp: Response<Incoming>,
    is_head: bool,
    state: Arc<ProxyState>,
    host: &str,
    blind: BlindEngine,
) -> Response<BoxBody> {
    // 6. Decide streaming vs buffered response scrubbing.
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let content_type = resp_headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let content_len = resp_headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok());

    let is_bodiless = is_head
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
        || status.is_informational();
    let is_sse = !is_bodiless && content_type.contains("text/event-stream");
    let encoded = resp_headers
        .get(header::CONTENT_ENCODING)
        .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"));
    let is_binary = !is_bodiless && (encoded || is_binary_content_type(&content_type));
    if is_binary {
        let allowed = state.config.egress.allow_uninspected_streams;
        state.audit.record(
            if allowed {
                "opaque_stream"
            } else {
                "request_blocked"
            },
            Some(host),
            None,
            Some("binary or encoded response"),
            !allowed,
        );
        if !allowed {
            return error_response(
                StatusCode::BAD_GATEWAY,
                "opaque-response",
                "uninspected responses disabled by policy",
            );
        }
    }
    let is_too_large =
        !is_bodiless && content_len.is_some_and(|n| n > state.config.egress.max_body_bytes);

    let mut scrubbed_any: Vec<String> = Vec::new();
    let mut builder = Response::builder().status(status);
    for (k, v) in resp_headers.iter() {
        let lower = k.as_str().to_ascii_lowercase();
        let preserve_cl = is_bodiless || is_binary;
        if is_hop_by_hop(&lower) || (!preserve_cl && lower == "content-length") {
            continue;
        }
        let (clean_val, scrubbed_hdr) = blind.scrub_response(v.as_bytes());
        for s in scrubbed_hdr {
            if !scrubbed_any.contains(&s) {
                scrubbed_any.push(s);
            }
        }
        if let Ok(hv) = HeaderValue::from_bytes(&clean_val) {
            builder = builder.header(k, hv);
        }
    }
    for sname in &scrubbed_any {
        state.audit.record(
            "response_scrubbed",
            Some(host),
            Some(sname),
            Some("echoed secret replaced with placeholder"),
            false,
        );
    }

    // 6a. Bodiless responses (`HEAD`, `204`, `304`, `1xx`): preserve headers, never add a body!
    if is_bodiless {
        return builder.body(full_body(Bytes::new())).unwrap_or_else(|_| {
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "build-error", "")
        });
    }

    // 6b. SSE / streaming text: zero-buffering cross-chunk secret scrubbing!
    if !is_binary && (is_sse || is_too_large || content_len.is_none()) {
        let body = StreamScrubBody {
            inner: resp.into_body(),
            scrubber: blind.stream_scrubber(),
            audit: state.audit.clone(),
            host: host.to_string(),
            flushed: false,
            scrubbed_names: Vec::new(),
        };
        return builder.body(body.boxed_unsync()).unwrap_or_else(|_| {
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "sse-error", "")
        });
    }

    // Opaque payloads require explicit policy handling above.
    if is_binary {
        return builder
            .body(resp.into_body().boxed_unsync())
            .unwrap_or_else(|_| {
                error_response(StatusCode::INTERNAL_SERVER_ERROR, "stream-error", "")
            });
    }

    // 6c. Standard buffered text/JSON response scrubbing with exact Content-Length.
    let resp_bytes = match timeout(
        state.deadline,
        Limited::new(resp.into_body(), state.config.egress.max_body_bytes).collect(),
    )
    .await
    {
        Ok(Ok(c)) => c.to_bytes(),
        _ => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                "response-read-error",
                "invalid or timed out response",
            )
        }
    };

    let (clean_body, scrubbed_body) = blind.scrub_response(&resp_bytes);
    let mut body_scrubbed_new = Vec::new();
    for s in scrubbed_body {
        if !scrubbed_any.contains(&s) {
            scrubbed_any.push(s.clone());
            body_scrubbed_new.push(s);
        }
    }
    for sname in &body_scrubbed_new {
        state.audit.record(
            "response_scrubbed",
            Some(host),
            Some(sname),
            Some("echoed secret replaced with placeholder"),
            false,
        );
    }

    builder = builder.header(header::CONTENT_LENGTH, clean_body.len().to_string());
    if !scrubbed_any.is_empty() {
        builder = builder.header(
            HeaderName::from_static("x-veil-scrubbed"),
            scrubbed_any.len().to_string(),
        );
    }
    builder
        .body(full_body(Bytes::from(clean_body)))
        .unwrap_or_else(|_| error_response(StatusCode::INTERNAL_SERVER_ERROR, "build-error", ""))
}

async fn send_h2(
    mut sender: H2Sender,
    mut req: Request<Full<Bytes>>,
) -> Result<Response<Incoming>> {
    let authority = req
        .headers_mut()
        .remove(header::HOST)
        .context("missing authority")?;
    req.headers_mut().remove(header::CONNECTION);
    *req.uri_mut() = Uri::builder()
        .scheme("https")
        .authority(authority.to_str()?)
        .path_and_query(
            req.uri()
                .path_and_query()
                .context("missing request path")?
                .clone(),
        )
        .build()?;
    *req.version_mut() = http::Version::HTTP_2;
    sender.ready().await?;
    Ok(sender.send_request(req).await?)
}
async fn send_http1<IO>(io: IO, req: Request<Full<Bytes>>) -> Result<Response<Incoming>>
where
    IO: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await?;
    Ok(resp)
}

async fn send_http1_with_upgrades<IO>(
    deadline: Duration,
    io: IO,
    req: Request<Full<Bytes>>,
) -> Result<Response<Incoming>>
where
    IO: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    let resp = timeout(deadline, sender.send_request(req)).await??;
    Ok(resp)
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    let has_upgrade = headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let has_conn_upgrade = headers
        .get(header::CONNECTION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("upgrade"))
        });
    has_upgrade && has_conn_upgrade
}

fn is_binary_content_type(ct_lower: &str) -> bool {
    ct_lower.starts_with("image/")
        || ct_lower.starts_with("audio/")
        || ct_lower.starts_with("video/")
        || ct_lower.starts_with("font/")
        || ct_lower.starts_with("application/octet-stream")
        || ct_lower.starts_with("application/wasm")
        || ct_lower.starts_with("application/zip")
        || ct_lower.starts_with("application/pdf")
        || ct_lower.starts_with("application/gzip")
        || ct_lower.starts_with("application/x-tar")
}

fn audit_event_for_reason(reason: &str) -> &'static str {
    if reason == "raw-secret-exfil" || reason == "encoded-secret-exfil" {
        "raw_secret_exfil"
    } else {
        "exfil_blocked"
    }
}

fn blocked_secret_response(host: &str, secret_name: &str, reason: &str) -> Response<BoxBody> {
    let msg = format!(
        "veil blocked potential secret exfiltration ({reason}): secret '{secret_name}' is not authorized for host '{host}'\n"
    );
    error_response(StatusCode::FORBIDDEN, reason, &msg)
}

fn error_response(status: StatusCode, reason: &str, msg: &str) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(HeaderName::from_static("x-veil-blocked"), reason)
        .header(header::CONTENT_LENGTH, msg.len().to_string())
        .body(full_body(Bytes::from(msg.to_string())))
        .expect("static error response")
}

fn is_self_proxy(host: &str, port: u16, proxy_addr: SocketAddr) -> bool {
    if port != proxy_addr.port() {
        return false;
    }
    let h = strip_port(host).to_ascii_lowercase();
    h == "127.0.0.1" || h == "localhost" || h == "::1"
}

fn is_hop_by_hop(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn parse_host_port(authority: &str, default_port: u16) -> Result<(String, u16)> {
    let authority: http::uri::Authority = authority.trim().parse()?;
    anyhow::ensure!(
        !authority.as_str().contains('@') && !authority.host().is_empty(),
        "invalid proxy host"
    );
    let host = authority.host();
    let port = if host.len() == authority.as_str().len() {
        default_port
    } else {
        authority.port_u16().context("invalid port")?
    };
    anyhow::ensure!(port > 0, "invalid port");
    let host = strip_port(host).trim_end_matches('.').to_ascii_lowercase();
    anyhow::ensure!(!host.is_empty(), "empty hostname");
    Ok((host, port))
}

fn extract_plain_http_target(req: &Request<Incoming>) -> Result<(String, u16)> {
    if let Some(a) = req.uri().authority() {
        return parse_host_port(a.as_str(), 80);
    }
    let hdr = req
        .headers()
        .get(header::HOST)
        .context("missing host")?
        .to_str()?;
    parse_host_port(hdr, 80)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_self_proxy_loopback_attempts() {
        let addr: SocketAddr = "127.0.0.1:44555".parse().unwrap();
        assert!(is_self_proxy("127.0.0.1", 44555, addr));
        assert!(is_self_proxy("localhost", 44555, addr));
        assert!(is_self_proxy("::1", 44555, addr));
        assert!(!is_self_proxy("127.0.0.1", 8080, addr));
        assert!(!is_self_proxy("api.stripe.com", 44555, addr));
    }

    #[test]
    fn detects_websocket_and_binary_types() {
        let mut h = HeaderMap::new();
        h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        h.insert(
            header::CONNECTION,
            HeaderValue::from_static("keep-alive, Upgrade"),
        );
        assert!(is_websocket_upgrade(&h));
        assert!(is_binary_content_type("image/png"));
        assert!(is_binary_content_type("application/octet-stream"));
        assert!(!is_binary_content_type("text/event-stream"));
        assert!(!is_binary_content_type("application/json"));
    }

    #[tokio::test]
    async fn sse_streaming_scrubs_split_secret_across_chunks() {
        let server_ca = Arc::new(VeilCa::generate_ephemeral().unwrap());
        let veil_ca = Arc::new(VeilCa::generate_ephemeral().unwrap());
        let host = "sse.good.local";
        let secret = "sk_live_STREAM_SPLIT_777";
        let placeholder = "__VEIL_sse000111222__";

        // Mock HTTPS server sending a chunked SSE stream with the secret split in half!
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(server_ca.server_config_for_host(host).unwrap());
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut req_buf = [0u8; 2048];
            let _ = tls.read(&mut req_buf).await;
            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            tls.write_all(hdr.as_bytes()).await.unwrap();
            let part1 = b"data: token=sk_live_STREAM_";
            let part2 = b"SPLIT_777\n\n";
            tls.write_all(format!("{:x}\r\n", part1.len()).as_bytes())
                .await
                .unwrap();
            tls.write_all(part1).await.unwrap();
            tls.write_all(b"\r\n").await.unwrap();
            tls.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            tls.write_all(format!("{:x}\r\n", part2.len()).as_bytes())
                .await
                .unwrap();
            tls.write_all(part2).await.unwrap();
            tls.write_all(b"\r\n0\r\n\r\n").await.unwrap();
            let _ = tls.shutdown().await;
        });

        let mut cfg = VeilConfig::default();
        cfg.egress.allow = vec![host.into()];
        let blind = BlindEngine::from_entries(vec![crate::blind::SecretEntry {
            env_name: "STREAM_KEY".into(),
            placeholder: placeholder.into(),
            real_value: secret.into(),
            allowed_domains: vec![host.into()],
            source: "test".into(),
        }]);
        let proxy = VeilProxy::start(ProxyOptions {
            config: cfg,
            blind,
            audit: AuditLogger::in_memory("sse-test".into()),
            ca: Arc::clone(&veil_ca),
            host_overrides: HashMap::from([(host.into(), addr)]),
            extra_roots: vec![server_ca.cert_der()],
            bind_addr: None,
        })
        .await
        .unwrap();

        let mut tcp = TcpStream::connect(proxy.addr()).await.unwrap();
        let connect = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
        tcp.write_all(connect.as_bytes()).await.unwrap();
        let mut cbuf = [0u8; 256];
        let n = tcp.read(&mut cbuf).await.unwrap();
        assert!(String::from_utf8_lossy(&cbuf[..n]).starts_with("HTTP/1.1 200"));

        let mut roots = RootCertStore::empty();
        roots.add(veil_ca.cert_der()).unwrap();
        let connector = TlsConnector::from(Arc::new(
            ClientConfig::builder_with_provider(crate::ca::tls_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ));
        let tls = connector
            .connect(ServerName::try_from(host.to_string()).unwrap(), tcp)
            .await
            .unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method("GET")
            .uri("/stream")
            .header(header::HOST, host)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&body);
        assert!(!text.contains(secret), "raw secret leaked in SSE: {text}");
        assert!(
            text.contains(placeholder),
            "placeholder missing in SSE: {text}"
        );
        proxy.shutdown();
    }

    #[tokio::test]
    async fn tls_passthrough_tunnels_without_mitm() {
        let server_ca = Arc::new(VeilCa::generate_ephemeral().unwrap());
        let veil_ca = Arc::new(VeilCa::generate_ephemeral().unwrap());
        let host = "pinned.ide.local";

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(server_ca.server_config_for_host(host).unwrap());
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = tls.read(&mut buf).await;
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            let _ = tls.shutdown().await;
        });

        let mut cfg = VeilConfig::default();
        cfg.egress.passthrough = vec![host.into()];
        let proxy = VeilProxy::start(ProxyOptions {
            config: cfg,
            blind: BlindEngine::from_entries(vec![]),
            audit: AuditLogger::in_memory("pt-test".into()),
            ca: veil_ca, // Client will NOT trust veil_ca — proves zero MITM!
            host_overrides: HashMap::from([(host.into(), addr)]),
            extra_roots: vec![],
            bind_addr: None,
        })
        .await
        .unwrap();

        let mut tcp = TcpStream::connect(proxy.addr()).await.unwrap();
        tcp.write_all(
            format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let mut cbuf = [0u8; 256];
        let n = tcp.read(&mut cbuf).await.unwrap();
        assert!(String::from_utf8_lossy(&cbuf[..n]).starts_with("HTTP/1.1 200"));

        // Trust ONLY the mock server CA (NOT veil CA) — succeeds only if true TLS passthrough!
        let mut roots = RootCertStore::empty();
        roots.add(server_ca.cert_der()).unwrap();
        let connector = TlsConnector::from(Arc::new(
            ClientConfig::builder_with_provider(crate::ca::tls_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ));
        let mut tls = connector
            .connect(ServerName::try_from(host.to_string()).unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut out = Vec::new();
        tls.read_to_end(&mut out).await.unwrap();
        assert!(String::from_utf8_lossy(&out).ends_with("ok"));
        proxy.shutdown();
    }

    #[tokio::test]
    async fn head_response_preserves_content_length_without_body() {
        let server_ca = Arc::new(VeilCa::generate_ephemeral().unwrap());
        let veil_ca = Arc::new(VeilCa::generate_ephemeral().unwrap());
        let host = "head.good.local";

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(server_ca.server_config_for_host(host).unwrap());
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = tls.read(&mut buf).await;
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4242\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });

        let mut cfg = VeilConfig::default();
        cfg.egress.allow = vec![host.into()];
        let proxy = VeilProxy::start(ProxyOptions {
            config: cfg,
            blind: BlindEngine::from_entries(vec![]),
            audit: AuditLogger::in_memory("head-test".into()),
            ca: Arc::clone(&veil_ca),
            host_overrides: HashMap::from([(host.into(), addr)]),
            extra_roots: vec![server_ca.cert_der()],
            bind_addr: None,
        })
        .await
        .unwrap();

        let mut tcp = TcpStream::connect(proxy.addr()).await.unwrap();
        tcp.write_all(
            format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let mut cbuf = [0u8; 256];
        let _ = tcp.read(&mut cbuf).await.unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(veil_ca.cert_der()).unwrap();
        let connector = TlsConnector::from(Arc::new(
            ClientConfig::builder_with_provider(crate::ca::tls_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ));
        let tls = connector
            .connect(ServerName::try_from(host.to_string()).unwrap(), tcp)
            .await
            .unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method("HEAD")
            .uri("/file.bin")
            .header(header::HOST, host)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some("4242")
        );
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(body.is_empty());
        proxy.shutdown();
    }

    #[test]
    fn parses_ports_and_normalizes_authorities() {
        assert_eq!(
            parse_host_port("[::1]:443", 80).unwrap(),
            ("::1".into(), 443)
        );
        assert_eq!(
            parse_host_port("Example.LOCAL.", 80).unwrap(),
            ("example.local".into(), 80)
        );
        for invalid in ["foo:0", "foo:abc", "foo:77777", "user@host", ""] {
            assert!(parse_host_port(invalid, 80).is_err());
        }
    }

    async fn fixture_response(raw: &[u8], upstream: &'static [u8]) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = socket.read(&mut buf).await;
            let _ = socket.write_all(upstream).await;
        });
        let mut config = VeilConfig::default();
        config.egress.max_body_bytes = 8;
        config.egress.allow = vec!["fixture.local".into()];
        config.egress.allow_uninspected_streams = false;
        let blind = BlindEngine::from_entries(vec![crate::blind::SecretEntry {
            env_name: "TEST".into(),
            real_value: "test-value".into(),
            placeholder: "__VEIL_0123456789ab__".into(),
            source: "fixture".into(),
            allowed_domains: vec!["fixture.local".into()],
        }]);
        let proxy = VeilProxy::start(ProxyOptions {
            config,
            blind,
            audit: AuditLogger::in_memory("test".into()),
            ca: Arc::new(VeilCa::generate_ephemeral().unwrap()),
            host_overrides: HashMap::from([("fixture.local".into(), addr)]),
            extra_roots: vec![],
            bind_addr: None,
        })
        .await
        .unwrap();
        let mut socket = TcpStream::connect(proxy.addr()).await.unwrap();
        socket.write_all(raw).await.unwrap();
        let mut response = Vec::new();
        timeout(Duration::from_secs(4), socket.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        task.abort();
        String::from_utf8(response).unwrap()
    }
    const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: fixture.local\r\nConnection: close\r\n\r\n";
    #[tokio::test]
    async fn rejects_oversized_chunked_upload() {
        let response=fixture_response(b"POST / HTTP/1.1\r\nHost: fixture.local\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n9\r\n123456789\r\n0\r\n\r\n",b"").await;
        assert!(response.starts_with("HTTP/1.1 413"), "{response}");
    }
    #[tokio::test]
    async fn scrubs_oversized_text_instead_of_skipping_inspection() {
        let response = fixture_response(
            GET,
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nContent-Type: text/plain\r\n\r\ntest-value",
        )
        .await;
        assert!(
            response.contains("__VEIL_0123456789ab__") && !response.contains("test-value"),
            "{response}"
        );
    }
    #[tokio::test]
    async fn rejects_opaque_responses_when_requested() {
        let response=fixture_response(GET,b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 3\r\n\r\nabc").await;
        assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    }
    #[tokio::test]
    async fn http2_tunnel_injects_scrubs_and_reuses_single_connection() {
        timeout(Duration::from_secs(8), async {
            let server_ca = VeilCa::generate_ephemeral().unwrap();
            let veil_ca = Arc::new(VeilCa::generate_ephemeral().unwrap());
            let host = "h2.example.test";
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let mut cfg = server_ca.server_config_for_host(host).unwrap();
            Arc::make_mut(&mut cfg).alpn_protocols = vec![b"h2".to_vec()];
            let acceptor = TlsAcceptor::from(cfg);
            tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let tls = acceptor.accept(tcp).await.unwrap();
                let service = service_fn(|req: Request<Incoming>| async move {
                    assert_eq!(req.version(), http::Version::HTTP_2);
                    assert_eq!(req.uri().host(), Some("h2.example.test"));
                    assert_eq!(req.headers()["x-key"], "synthetic-12345");
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                        b"echo synthetic-12345",
                    ))))
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
            let mut cfg = VeilConfig::default();
            cfg.egress.allow = vec![host.into()];
            let blind = BlindEngine::from_entries(vec![crate::blind::SecretEntry {
                env_name: "H2_KEY".into(),
                placeholder: "__VEIL_h2_test__".into(),
                real_value: "synthetic-12345".into(),
                allowed_domains: vec![host.into()],
                source: "fixture".into(),
            }]);
            let proxy = VeilProxy::start(ProxyOptions {
                config: cfg,
                blind,
                audit: AuditLogger::in_memory("h2".into()),
                ca: veil_ca.clone(),
                host_overrides: HashMap::from([(host.into(), addr)]),
                extra_roots: vec![server_ca.cert_der()],
                bind_addr: None,
            })
            .await
            .unwrap();
            let mut tcp = TcpStream::connect(proxy.addr()).await.unwrap();
            tcp.write_all(
                format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
            let mut buf = [0; 256];
            let n = tcp.read(&mut buf).await.unwrap();
            assert!(buf[..n].starts_with(b"HTTP/1.1 200"));
            let mut roots = RootCertStore::empty();
            roots.add(veil_ca.cert_der()).unwrap();
            let mut client = ClientConfig::builder_with_provider(crate::ca::tls_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            client.alpn_protocols = vec![b"h2".to_vec()];
            let tls = TlsConnector::from(Arc::new(client))
                .connect(ServerName::try_from(host).unwrap(), tcp)
                .await
                .unwrap();
            let (mut sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                    .await
                    .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            for domain in [host, "other.example.test", host] {
                let req = Request::builder()
                    .uri(format!("https://{domain}/test"))
                    .header("x-key", "__VEIL_h2_test__")
                    .body(Full::new(Bytes::new()))
                    .unwrap();
                let response = sender.send_request(req).await.unwrap();
                if domain != host {
                    assert_eq!(response.status(), 421);
                    continue;
                }
                assert_eq!(response.status(), 200);
                assert_eq!(
                    response.into_body().collect().await.unwrap().to_bytes(),
                    "echo __VEIL_h2_test__"
                );
            }
            proxy.shutdown();
        })
        .await
        .unwrap();
    }
}
