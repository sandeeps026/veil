use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use http::{
    header, HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri,
};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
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

const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);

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

struct ProxyState {
    config: VeilConfig,
    blind: BlindEngine,
    audit: AuditLogger,
    ca: Arc<VeilCa>,
    host_overrides: HashMap<String, SocketAddr>,
    tls_connector: TlsConnector,
    proxy_addr: SocketAddr,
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

        let state = Arc::new(ProxyState {
            config: opts.config,
            blind: opts.blind,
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
                                let st = Arc::clone(&state);
                                tokio::spawn(async move {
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
    let n = stream.peek(&mut peek_buf).await?;
    if n == 0 {
        return Ok(());
    }
    let preview = String::from_utf8_lossy(&peek_buf[..n]);
    if preview.starts_with("CONNECT ") {
        let mut req_bytes = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let read = stream.read(&mut tmp).await?;
            if read == 0 {
                return Ok(());
            }
            req_bytes.extend_from_slice(&tmp[..read]);
            if req_bytes.windows(4).any(|w| w == b"\r\n\r\n") || req_bytes.len() > 16384 {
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
            let connect_fut = connect_upstream(&state, &host, port);
            let mut upstream = match timeout(UPSTREAM_TIMEOUT, connect_fut).await {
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

        let server_cfg = state.ca.server_config_for_host(&host)?;
        let acceptor = TlsAcceptor::from(server_cfg);
        let tls_stream = match acceptor.accept(stream).await {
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

        let host_arc = Arc::new(host);
        let io = TokioIo::new(tls_stream);
        let svc = service_fn(move |req: Request<Incoming>| {
            let st = Arc::clone(&state);
            let h = Arc::clone(&host_arc);
            async move { Ok::<_, Infallible>(forward_http(req, &h, port, true, st).await) }
        });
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
    let ws_upgrade = is_websocket_upgrade(req.headers());
    let method: Method = req.method().clone();

    // 1. Inspect URI path + query.
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let clean_path_and_query = match state
        .blind
        .inspect_and_inject(host, path_and_query.as_bytes())
    {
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
        match state.blind.inspect_and_inject(host, value.as_bytes()) {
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

    if !out_headers.contains_key(header::HOST) {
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

        let tcp = match timeout(UPSTREAM_TIMEOUT, connect_upstream(&state, host, port)).await {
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
            let tls = match timeout(UPSTREAM_TIMEOUT, state.tls_connector.connect(sni, tcp)).await {
                Ok(Ok(t)) => t,
                _ => {
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        "upstream-tls-failed",
                        "websocket TLS handshake failed\n",
                    );
                }
            };
            match send_http1_with_upgrades(TokioIo::new(tls), out_req).await {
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
            match send_http1_with_upgrades(TokioIo::new(tcp), out_req).await {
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
        let mut resp_builder = Response::builder().status(status);
        for (k, v) in upstream_resp.headers() {
            resp_builder = resp_builder.header(k, v);
        }

        if status == StatusCode::SWITCHING_PROTOCOLS {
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

        let body_bytes = upstream_resp
            .into_body()
            .collect()
            .await
            .map(|c| c.to_bytes())
            .unwrap_or_default();
        return resp_builder
            .body(full_body(body_bytes))
            .unwrap_or_else(|_| error_response(StatusCode::BAD_GATEWAY, "ws-error", ""));
    }

    // 4. Collect and inspect standard request body.
    let body_bytes = match req.into_body().collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(e) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                "body-read-error",
                &format!("failed to read request body: {e}\n"),
            );
        }
    };
    if body_bytes.len() > state.config.egress.max_body_bytes {
        return error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "body-too-large",
            "request body exceeds veil inspection limit\n",
        );
    }

    let final_body = match state.blind.inspect_and_inject(host, &body_bytes) {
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

    // 5. Connect & send upstream request (with timeout on handshake & headers only).
    let tcp = match timeout(UPSTREAM_TIMEOUT, connect_upstream(&state, host, port)).await {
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
            UPSTREAM_TIMEOUT,
            state.tls_connector.connect(server_name, tcp),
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
        match timeout(UPSTREAM_TIMEOUT, send_http1(TokioIo::new(tls), out_req)).await {
            Ok(r) => r,
            Err(_) => Err(anyhow!("upstream HTTP request timed out")),
        }
    } else {
        match timeout(UPSTREAM_TIMEOUT, send_http1(TokioIo::new(tcp), out_req)).await {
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

    let is_sse = content_type.contains("text/event-stream");
    let is_binary = is_binary_content_type(&content_type);
    let is_too_large = content_len.is_some_and(|n| n > state.config.egress.max_body_bytes);

    let mut scrubbed_any: Vec<String> = Vec::new();
    let mut builder = Response::builder().status(status);
    for (k, v) in resp_headers.iter() {
        let lower = k.as_str().to_ascii_lowercase();
        if is_hop_by_hop(&lower) || (!is_binary && !is_too_large && lower == "content-length") {
            continue;
        }
        let (clean_val, scrubbed_hdr) = state.blind.scrub_response(v.as_bytes());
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

    // 6a. SSE / streaming text: zero-buffering cross-chunk secret scrubbing!
    if is_sse {
        let body = StreamScrubBody {
            inner: resp.into_body(),
            scrubber: state.blind.stream_scrubber(),
            audit: state.audit.clone(),
            host: host.to_string(),
            flushed: false,
            scrubbed_names: Vec::new(),
        };
        return builder.body(body.boxed_unsync()).unwrap_or_else(|_| {
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "sse-error", "")
        });
    }

    // 6b. Binary or oversized responses: stream straight through without OOM.
    if is_binary || is_too_large {
        return builder
            .body(resp.into_body().boxed_unsync())
            .unwrap_or_else(|_| {
                error_response(StatusCode::INTERNAL_SERVER_ERROR, "stream-error", "")
            });
    }

    // 6c. Standard buffered text/JSON response scrubbing with exact Content-Length.
    let resp_bytes = match resp.into_body().collect().await {
        Ok(c) => c.to_bytes(),
        Err(e) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                "response-read-error",
                &format!("failed to read upstream response: {e}\n"),
            );
        }
    };

    let (clean_body, scrubbed_body) = state.blind.scrub_response(&resp_bytes);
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
    let resp = sender.send_request(req).await?;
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
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("empty CONNECT authority"));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip, after) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("invalid IPv6 authority"))?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>()?,
            None => default_port,
        };
        return Ok((ip.to_string(), port));
    }
    if let Some((h, p)) = trimmed.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return Ok((h.to_ascii_lowercase(), port));
        }
    }
    Ok((trimmed.to_ascii_lowercase(), default_port))
}

fn extract_plain_http_target(req: &Request<Incoming>) -> Result<(String, u16)> {
    if let Some(host) = req.uri().host() {
        let port = req.uri().port_u16().unwrap_or(80);
        return Ok((host.to_ascii_lowercase(), port));
    }
    let host_hdr = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| anyhow!("missing Host header"))?;
    let host = strip_port(host_hdr).to_ascii_lowercase();
    let port = host_hdr
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(80);
    Ok((host, port))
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
}
