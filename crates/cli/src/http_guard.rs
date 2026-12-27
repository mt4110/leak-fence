//! Local live HTTP reverse-proxy guard (`leak-fence http-guard` / `demo-http`).
//!
//! Uses only `std::net` + `leak_fence_core::inspect` + in-process daily quota
//! tracking (zero extra crate dependencies) so API IDOR, unapproved fields, and
//! mass-scraping quota overruns are enforced Fail-Closed on real HTTP traffic
//! with quantitative primary evidence JSON.

use leak_fence_core::{Context, MAX_BODY_BYTES, Policy, inspect};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn current_utc_day() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() / 86_400)
        .unwrap_or(0)
}

#[derive(Default)]
struct GuardMetrics {
    requests_total: u64,
    allowed_count: u64,
    blocked_count: u64,
    blocked_by_reason: BTreeMap<String, u64>,
    upstream_sensitive_bytes_intercepted: u64,
    downstream_leaked_bytes: u64,
    quota_utc_day: u64,
    quota_records_used: u64,
    quota_bytes_used: u64,
    latencies_ms: Vec<f64>,
}

impl GuardMetrics {
    fn maybe_reset_utc_day(&mut self) {
        let today = current_utc_day();
        if self.quota_utc_day != today {
            self.quota_utc_day = today;
            self.quota_records_used = 0;
            self.quota_bytes_used = 0;
        }
    }
}

fn write_http_response_with_headers(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    extra_headers: &[(String, String)],
    body: &[u8],
    omit_body: bool,
) -> io::Result<()> {
    let mut header = format!("HTTP/1.1 {status} {reason}\r\n");
    let mut has_content_type = false;
    let mut has_content_length = false;
    for (k, v) in extra_headers {
        if k.eq_ignore_ascii_case("content-type") {
            has_content_type = true;
        }
        if k.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
        }
        header.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_content_type && status != 204 && status != 304 {
        header.push_str("Content-Type: application/json\r\n");
    }
    if !has_content_length && status != 204 && status != 304 {
        header.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    header.push_str("Connection: close\r\n\r\n");
    stream.write_all(header.as_bytes())?;
    if !omit_body {
        stream.write_all(body)?;
    }
    stream.flush()
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &[u8],
) -> io::Result<()> {
    write_http_response_with_headers(stream, status, reason, &[], body, false)
}

fn set_remaining_read_timeout(stream: &TcpStream, deadline: Instant) -> Result<(), &'static str> {
    let now = Instant::now();
    if now >= deadline {
        return Err("read_timeout");
    }
    let rem = deadline.saturating_duration_since(now);
    let _ = stream.set_read_timeout(Some(rem));
    Ok(())
}

fn read_chunked_body(
    stream: &mut TcpStream,
    mut buf: Vec<u8>,
    max_body: usize,
    deadline: Instant,
) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut tmp = [0u8; 4096];
    let raw_cap = max_body.saturating_add(32_768);

    fn ensure_bytes(
        stream: &mut TcpStream,
        buf: &mut Vec<u8>,
        needed: usize,
        raw_cap: usize,
        deadline: Instant,
    ) -> Result<(), &'static str> {
        let mut local_tmp = [0u8; 4096];
        while buf.len() < needed {
            if buf.len() > raw_cap {
                return Err("byte_limit");
            }
            set_remaining_read_timeout(stream, deadline)?;
            let n = stream.read(&mut local_tmp).map_err(|_| "io_read")?;
            if n == 0 {
                return Err("truncated_chunked");
            }
            buf.extend_from_slice(&local_tmp[..n]);
        }
        Ok(())
    }

    loop {
        let crlf_rel = loop {
            if let Some(rel) = buf[pos..].windows(2).position(|w| w == b"\r\n") {
                break rel;
            }
            if buf.len() > raw_cap {
                return Err("byte_limit");
            }
            set_remaining_read_timeout(stream, deadline)?;
            let n = stream.read(&mut tmp).map_err(|_| "io_read")?;
            if n == 0 {
                return Err("truncated_chunked");
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let size_line =
            std::str::from_utf8(&buf[pos..pos + crlf_rel]).map_err(|_| "invalid_chunked")?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| "invalid_chunked")?;
        pos += crlf_rel + 2;
        if chunk_len == 0 {
            // Drain trailer block until terminating CRLF
            loop {
                if buf[pos..].starts_with(b"\r\n") {
                    return Ok(out);
                }
                if buf[pos..].windows(4).any(|w| w == b"\r\n\r\n") {
                    return Ok(out);
                }
                if buf.len() > raw_cap {
                    return Err("byte_limit");
                }
                set_remaining_read_timeout(stream, deadline)?;
                let n = stream.read(&mut tmp).map_err(|_| "io_read")?;
                if n == 0 {
                    return Err("truncated_chunked");
                }
                buf.extend_from_slice(&tmp[..n]);
            }
        }
        if out.len().saturating_add(chunk_len) > max_body {
            return Err("byte_limit");
        }
        ensure_bytes(
            stream,
            &mut buf,
            pos.saturating_add(chunk_len + 2),
            raw_cap,
            deadline,
        )?;
        out.extend_from_slice(&buf[pos..pos + chunk_len]);
        if &buf[pos + chunk_len..pos + chunk_len + 2] != b"\r\n" {
            return Err("invalid_chunked");
        }
        pos += chunk_len + 2;
    }
}

fn read_http_message_from_buf(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    max_body: usize,
    is_request: bool,
    bodyless_response: bool,
    deadline: Instant,
) -> Result<(String, Vec<u8>), &'static str> {
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 32_768 {
            return Err("header_too_large");
        }
        set_remaining_read_timeout(stream, deadline)?;
        let n = stream.read(&mut chunk).map_err(|_| "io_read")?;
        if n == 0 {
            return Err("eof");
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| "invalid_header")?
        .to_string();
    buf.drain(..header_end);

    if !is_request {
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or("bad_upstream_status")?;
        // HEAD responses, 1xx informational responses (except 101), 204, and 304 have no body.
        if bodyless_response
            || ((100..200).contains(&status) && status != 101)
            || status == 204
            || status == 304
        {
            return Ok((head, Vec::new()));
        }
    }

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut expect_header: Option<String> = None;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().ok();
            } else if k.trim().eq_ignore_ascii_case("transfer-encoding") {
                if v.to_ascii_lowercase().contains("chunked") {
                    is_chunked = true;
                } else {
                    return Err("unsupported_transfer_encoding");
                }
            } else if is_request && k.trim().eq_ignore_ascii_case("expect") {
                expect_header = Some(v.trim().to_string());
            }
        }
    }
    if let Some(exp) = expect_header {
        if !exp.eq_ignore_ascii_case("100-continue")
            || content_length.is_some_and(|len| len > max_body)
        {
            return Err("expectation_failed");
        }
        stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .and_then(|_| stream.flush())
            .map_err(|_| "io_write")?;
    }
    let mut body = std::mem::take(buf);
    if is_chunked {
        body = read_chunked_body(stream, body, max_body, deadline)?;
    } else if let Some(len) = content_length {
        if len > max_body {
            return Err("byte_limit");
        }
        while body.len() < len {
            set_remaining_read_timeout(stream, deadline)?;
            let n = stream.read(&mut chunk).map_err(|_| "io_read")?;
            if n == 0 {
                return Err("truncated_body");
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(len);
    } else if !is_request {
        while body.len() <= max_body {
            set_remaining_read_timeout(stream, deadline)?;
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => body.extend_from_slice(&chunk[..n]),
                Err(_) => return Err("io_read"),
            }
        }
        if body.len() > max_body {
            return Err("byte_limit");
        }
    } else {
        // An HTTP request without Transfer-Encoding or Content-Length has an empty body.
        body.clear();
    }
    Ok((head, body))
}

fn read_http_message(
    stream: &mut TcpStream,
    max_body: usize,
    is_request: bool,
) -> Result<(String, Vec<u8>), &'static str> {
    let mut buf = Vec::with_capacity(4096);
    let deadline = Instant::now() + Duration::from_secs(5);
    read_http_message_from_buf(stream, &mut buf, max_body, is_request, false, deadline)
}

fn strip_representation_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(k, _)| {
            !matches!(
                k.to_ascii_lowercase().as_str(),
                "content-encoding"
                    | "content-type"
                    | "content-language"
                    | "content-location"
                    | "content-md5"
                    | "content-range"
                    | "content-digest"
                    | "repr-digest"
                    | "digest"
                    | "etag"
                    | "last-modified"
            )
        })
        .cloned()
        .collect()
}

type UpstreamResponse = (u16, String, Vec<(String, String)>, Vec<u8>);

fn forward_to_upstream(
    upstream: &str,
    request_head: &str,
    request_body: &[u8],
) -> Result<UpstreamResponse, &'static str> {
    let mut lines = request_head.lines();
    let first_line = lines.next().ok_or("bad_request")?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next().ok_or("bad_request")?;
    let path = parts.next().ok_or("bad_request")?;
    let is_head = method.eq_ignore_ascii_case("HEAD");
    let mut up = TcpStream::connect(upstream).map_err(|_| "upstream_connect")?;
    let _ = up.set_write_timeout(Some(Duration::from_secs(5)));
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {upstream}\r\nConnection: close\r\nAccept-Encoding: identity\r\n"
    );
    let mut had_body_framing = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, _)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            if kl == "content-length" || kl == "transfer-encoding" {
                had_body_framing = true;
                continue;
            }
            if kl == "host" || kl == "connection" || kl == "expect" || kl == "accept-encoding" {
                continue;
            }
            req.push_str(line);
            req.push_str("\r\n");
        }
    }
    if !request_body.is_empty() || had_body_framing {
        req.push_str(&format!("Content-Length: {}\r\n", request_body.len()));
    }
    req.push_str("\r\n");
    up.write_all(req.as_bytes()).map_err(|_| "upstream_write")?;
    if !request_body.is_empty() {
        up.write_all(request_body).map_err(|_| "upstream_write")?;
    }
    up.flush().map_err(|_| "upstream_write")?;
    let mut read_buf = Vec::with_capacity(4096);
    let resp_deadline = Instant::now() + Duration::from_secs(5);
    let mut info_count = 0usize;
    let (resp_head, body, status, reason) = loop {
        let (resp_head, body) = read_http_message_from_buf(
            &mut up,
            &mut read_buf,
            MAX_BODY_BYTES,
            false,
            is_head,
            resp_deadline,
        )?;
        let status_line = resp_head.lines().next().ok_or("bad_upstream_status")?;
        let mut sp = status_line.splitn(3, ' ');
        let _ver = sp.next().ok_or("bad_upstream_status")?;
        let status = sp
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or("bad_upstream_status")?;
        let reason = sp.next().unwrap_or("OK").to_string();
        if (100..200).contains(&status) && status != 101 {
            info_count += 1;
            if info_count > 8 {
                return Err("too_many_informational_responses");
            }
            continue;
        }
        break (resp_head, body, status, reason);
    };
    let resp_lines = resp_head.lines().skip(1);
    let mut forward_headers = Vec::new();
    for line in resp_lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            if matches!(
                kl.as_str(),
                "connection"
                    | "keep-alive"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "te"
                    | "trailer"
                    | "transfer-encoding"
                    | "upgrade"
            ) || (kl == "content-length" && !is_head)
            {
                continue;
            }
            forward_headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok((status, reason, forward_headers, body))
}

fn handle_client(
    mut client: TcpStream,
    upstream: &str,
    policy: &Policy,
    context: &Context,
    metrics: &Arc<Mutex<GuardMetrics>>,
) {
    let started = Instant::now();
    let (req_head, req_body) = match read_http_message(&mut client, 65_536, true) {
        Ok(v) => v,
        Err("expectation_failed") => {
            let _ = write_http_response(
                &mut client,
                417,
                "Expectation Failed",
                br#"{"error":"expectation_failed"}"#,
            );
            return;
        }
        Err(_) => {
            let _ = write_http_response(
                &mut client,
                400,
                "Bad Request",
                br#"{"error":"bad_request"}"#,
            );
            return;
        }
    };
    let is_head = req_head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().next())
        .is_some_and(|m| m.eq_ignore_ascii_case("HEAD"));

    let (up_status, up_reason, up_headers, upstream_body) =
        match forward_to_upstream(upstream, &req_head, &req_body) {
            Ok(v) => v,
            Err(reason) => {
                if let Ok(mut m) = metrics.lock() {
                    m.requests_total += 1;
                    m.blocked_count += 1;
                    *m.blocked_by_reason.entry(reason.to_string()).or_default() += 1;
                    m.latencies_ms
                        .push(started.elapsed().as_secs_f64() * 1000.0);
                }
                let payload = format!(r#"{{"error":"{reason}"}}"#);
                let _ = write_http_response_with_headers(
                    &mut client,
                    502,
                    "Bad Gateway",
                    &[],
                    payload.as_bytes(),
                    is_head,
                );
                return;
            }
        };

    if !(200..300).contains(&up_status) {
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        if up_status == 304 {
            if let Ok(mut m) = metrics.lock() {
                m.maybe_reset_utc_day();
                m.requests_total += 1;
                m.allowed_count += 1;
                m.latencies_ms.push(elapsed_ms);
            }
            let _ = write_http_response_with_headers(
                &mut client,
                up_status,
                &up_reason,
                &up_headers,
                &[],
                true,
            );
            return;
        }
        if let Ok(mut m) = metrics.lock() {
            m.requests_total += 1;
            m.blocked_count += 1;
            *m.blocked_by_reason
                .entry(format!("upstream_status_{up_status}"))
                .or_default() += 1;
            m.upstream_sensitive_bytes_intercepted = m
                .upstream_sensitive_bytes_intercepted
                .saturating_add(upstream_body.len() as u64);
            m.latencies_ms.push(elapsed_ms);
        }
        let payload = format!(r#"{{"error":"upstream_status_{up_status}"}}"#);
        let safe_headers: Vec<(String, String)> = strip_representation_headers(&up_headers)
            .into_iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("content-length"))
            .collect();
        let _ = write_http_response_with_headers(
            &mut client,
            up_status,
            &up_reason,
            &safe_headers,
            payload.as_bytes(),
            is_head,
        );
        return;
    }

    if is_head || up_status == 204 {
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        if let Ok(mut m) = metrics.lock() {
            m.maybe_reset_utc_day();
            m.requests_total += 1;
            m.allowed_count += 1;
            m.latencies_ms.push(elapsed_ms);
        }
        let _ = write_http_response_with_headers(
            &mut client,
            up_status,
            &up_reason,
            &up_headers,
            &[],
            true,
        );
        return;
    }

    let decision = inspect(&upstream_body, policy, context);
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;

    match decision {
        Ok(cost) => {
            let mut m = metrics.lock().expect("metrics lock");
            m.maybe_reset_utc_day();
            m.requests_total += 1;
            let next_records = m.quota_records_used.saturating_add(cost.records);
            let next_bytes = m.quota_bytes_used.saturating_add(cost.bytes);
            if next_records > policy.daily_records {
                m.blocked_count += 1;
                *m.blocked_by_reason
                    .entry("daily_records_exceeded".to_string())
                    .or_default() += 1;
                m.upstream_sensitive_bytes_intercepted = m
                    .upstream_sensitive_bytes_intercepted
                    .saturating_add(upstream_body.len() as u64);
                m.latencies_ms.push(elapsed_ms);
                drop(m);
                let _ = write_http_response(
                    &mut client,
                    429,
                    "Too Many Requests",
                    br#"{"error":"daily_records_exceeded"}"#,
                );
                return;
            }
            if next_bytes > policy.daily_bytes {
                m.blocked_count += 1;
                *m.blocked_by_reason
                    .entry("daily_bytes_exceeded".to_string())
                    .or_default() += 1;
                m.upstream_sensitive_bytes_intercepted = m
                    .upstream_sensitive_bytes_intercepted
                    .saturating_add(upstream_body.len() as u64);
                m.latencies_ms.push(elapsed_ms);
                drop(m);
                let _ = write_http_response(
                    &mut client,
                    429,
                    "Too Many Requests",
                    br#"{"error":"daily_bytes_exceeded"}"#,
                );
                return;
            }
            m.quota_records_used = next_records;
            m.quota_bytes_used = next_bytes;
            m.allowed_count += 1;
            m.latencies_ms.push(elapsed_ms);
            drop(m);
            let _ = write_http_response_with_headers(
                &mut client,
                up_status,
                &up_reason,
                &up_headers,
                &upstream_body,
                false,
            );
        }
        Err(reason) => {
            let code = reason.code();
            let mut m = metrics.lock().expect("metrics lock");
            m.requests_total += 1;
            m.blocked_count += 1;
            *m.blocked_by_reason.entry(code.to_string()).or_default() += 1;
            m.upstream_sensitive_bytes_intercepted = m
                .upstream_sensitive_bytes_intercepted
                .saturating_add(upstream_body.len() as u64);
            m.latencies_ms.push(elapsed_ms);
            drop(m);
            let payload = format!(r#"{{"error":"{code}"}}"#);
            let _ = write_http_response(&mut client, 403, "Forbidden", payload.as_bytes());
        }
    }
}

fn median_ms(latencies: &[f64]) -> f64 {
    if latencies.is_empty() {
        return 0.0;
    }
    let mut sorted = latencies.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    sorted[sorted.len() / 2]
}

fn evidence_json(policy: &Policy, m: &GuardMetrics) -> serde_json::Value {
    json!({
        "schema_version": 1,
        "tool": "leak-fence",
        "mode": "http-guard",
        "contract_id": policy.id,
        "daily_records_limit": policy.daily_records,
        "daily_bytes_limit": policy.daily_bytes,
        "requests_total": m.requests_total,
        "allowed_count": m.allowed_count,
        "blocked_count": m.blocked_count,
        "blocked_by_reason": m.blocked_by_reason,
        "upstream_sensitive_bytes_intercepted": m.upstream_sensitive_bytes_intercepted,
        "downstream_leaked_bytes": m.downstream_leaked_bytes,
        "quota_records_used": m.quota_records_used,
        "quota_bytes_used": m.quota_bytes_used,
        "latency_p50_ms": median_ms(&m.latencies_ms),
    })
}

pub fn run_http_guard(
    args: &[&str],
    load_policies: fn(&str) -> Result<Vec<Policy>, &'static str>,
    read_file_bounded: fn(&str, usize) -> Result<Vec<u8>, &'static str>,
) -> ExitCode {
    let mut listen = "127.0.0.1:0";
    let mut upstream: Option<&str> = None;
    let mut policies_path: Option<&str> = None;
    let mut contract: Option<&str> = None;
    let mut context_path: Option<&str> = None;
    let mut max_requests: Option<u64> = None;
    let mut ready_file: Option<&str> = None;
    let mut evidence_out: Option<&str> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--listen" => {
                let Some(v) = args.get(i + 1) else {
                    return super::failure("usage");
                };
                listen = v;
                i += 2;
            }
            "--upstream" => {
                let Some(v) = args.get(i + 1) else {
                    return super::failure("usage");
                };
                upstream = Some(v);
                i += 2;
            }
            "--policies" => {
                let Some(v) = args.get(i + 1) else {
                    return super::failure("usage");
                };
                policies_path = Some(v);
                i += 2;
            }
            "--contract" => {
                let Some(v) = args.get(i + 1) else {
                    return super::failure("usage");
                };
                contract = Some(v);
                i += 2;
            }
            "--context" => {
                let Some(v) = args.get(i + 1) else {
                    return super::failure("usage");
                };
                context_path = Some(v);
                i += 2;
            }
            "--max-requests" => {
                let Some(v) = args.get(i + 1) else {
                    return super::failure("usage");
                };
                let Ok(n) = v.parse::<u64>() else {
                    return super::failure("usage");
                };
                max_requests = Some(n);
                i += 2;
            }
            "--ready-file" => {
                let Some(v) = args.get(i + 1) else {
                    return super::failure("usage");
                };
                ready_file = Some(v);
                i += 2;
            }
            "--evidence-out" => {
                let Some(v) = args.get(i + 1) else {
                    return super::failure("usage");
                };
                evidence_out = Some(v);
                i += 2;
            }
            _ => return super::failure("usage"),
        }
    }

    let (Some(upstream), Some(policies_path), Some(contract), Some(context_path)) =
        (upstream, policies_path, contract, context_path)
    else {
        return super::failure("usage");
    };

    let policies = match load_policies(policies_path) {
        Ok(p) => p,
        Err(reason) => return super::failure(reason),
    };
    let Some(policy) = policies.into_iter().find(|p| p.id == contract) else {
        return super::denied("unconfigured_contract");
    };
    let context: Context = match read_file_bounded(context_path, 1_700_000) {
        Ok(bytes) => match serde_json::from_slice(&bytes) {
            Ok(c) => c,
            Err(_) => return super::failure("context_json"),
        },
        Err(r) => return super::failure(r),
    };

    let listener = match TcpListener::bind(listen) {
        Ok(l) => l,
        Err(_) => return super::failure("bind_failed"),
    };
    let Ok(local_addr) = listener.local_addr() else {
        return super::failure("bind_failed");
    };
    if !local_addr.ip().is_loopback() {
        return super::failure("non_loopback_bind_forbidden");
    }

    if let Some(rf) = ready_file
        && fs::write(rf, format!("http://{local_addr}\n")).is_err()
    {
        return super::failure("ready_file");
    }
    eprintln!("leak-fence http-guard listening on http://{local_addr}");

    let metrics = Arc::new(Mutex::new(GuardMetrics::default()));
    let mut handled = 0u64;
    for incoming in listener.incoming() {
        let Ok(stream) = incoming else { continue };
        handle_client(stream, upstream, &policy, &context, &metrics);
        handled += 1;
        if let Some(limit) = max_requests
            && handled >= limit
        {
            break;
        }
    }

    let report = {
        let m = metrics.lock().expect("metrics lock");
        evidence_json(&policy, &m)
    };
    if let Some(out) = evidence_out {
        if let Some(parent) = Path::new(out).parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        if fs::write(out, format!("{report}\n")).is_err() {
            return super::failure("evidence_write");
        }
    }
    super::output(report, 0)
}

fn raw_http_get(addr: &str, path: &str) -> Result<(u16, Vec<u8>), &'static str> {
    let mut stream = TcpStream::connect(addr).map_err(|_| "connect")?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).map_err(|_| "write")?;
    stream.flush().map_err(|_| "write")?;
    let (head, body) = read_http_message(&mut stream, MAX_BODY_BYTES, false)?;
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("bad_status")?;
    Ok((status, body))
}

/// Self-contained Before vs After live HTTP simulation proving LeakFence blocks
/// IDOR (foreign tenant), unapproved sensitive fields, and mass scraping quota overrun.
pub fn run_demo_http(args: &[&str]) -> ExitCode {
    let mut evidence_out: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--evidence-out" => {
                let Some(v) = args.get(i + 1) else {
                    return super::failure("usage");
                };
                evidence_out = Some(v);
                i += 2;
            }
            _ => return super::failure("usage"),
        }
    }

    let mut policies: Vec<Policy> =
        match serde_json::from_slice(include_bytes!("../../../examples/contracts.json")) {
            Ok(p) => p,
            Err(_) => return super::failure("demo_configuration"),
        };
    let mut policy = policies.remove(0);
    // Tight daily quota (1 record) so the 2nd legitimate-looking scrape is blocked by quota.
    policy.daily_records = 1;
    let context: Context =
        match serde_json::from_slice(include_bytes!("../../../examples/inspection/context.json")) {
            Ok(c) => c,
            Err(_) => return super::failure("demo_configuration"),
        };

    let allowed_body = include_bytes!("../../../examples/inspection/allowed.json").to_vec();
    let idor_body = include_bytes!("../../../examples/inspection/foreign-tenant.json").to_vec();
    let extra_body = include_bytes!("../../../examples/inspection/extra-field.json").to_vec();

    // Start leaky upstream serving 8 requests (4 Before direct + 4 After guarded)
    let up_listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(_) => return super::failure("bind_failed"),
    };
    let up_addr = up_listener.local_addr().unwrap().to_string();
    let a_clone = allowed_body.clone();
    let i_clone = idor_body.clone();
    let e_clone = extra_body.clone();
    let up_thread = thread::spawn(move || {
        for incoming in up_listener.incoming().take(8) {
            let Ok(mut s) = incoming else { break };
            let Ok((head, _)) = read_http_message(&mut s, 4096, true) else {
                continue;
            };
            let path = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            let payload = match path {
                "/idor" => &i_clone,
                "/extra" => &e_clone,
                _ => &a_clone,
            };
            let _ = write_http_response(&mut s, 200, "OK", payload);
        }
    });

    // BEFORE: Direct upstream without LeakFence (measures exact unauthorized bytes leaked)
    let mut before_leaked_bytes = 0u64;
    let mut before_leaked_records = 0u64;
    for path in ["/allowed", "/idor", "/extra", "/scrape"] {
        let Ok((status, body)) = raw_http_get(&up_addr, path) else {
            return super::failure("before_http_failed");
        };
        if status == 200 && path != "/allowed" {
            before_leaked_bytes += body.len() as u64;
            before_leaked_records += 1;
        }
    }

    // AFTER: Through live LeakFence http-guard
    let guard_listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(_) => return super::failure("bind_failed"),
    };
    let guard_addr = guard_listener.local_addr().unwrap().to_string();
    let metrics = Arc::new(Mutex::new(GuardMetrics::default()));
    let m_bg = Arc::clone(&metrics);
    let up_bg = up_addr.clone();
    let pol_bg = policy.clone();
    let ctx_bg = context.clone();
    let guard_thread = thread::spawn(move || {
        for incoming in guard_listener.incoming().take(4) {
            let Ok(stream) = incoming else { break };
            handle_client(stream, &up_bg, &pol_bg, &ctx_bg, &m_bg);
        }
    });

    let mut statuses = BTreeMap::new();
    let mut after_leaked_bytes = 0u64;
    for path in ["/allowed", "/idor", "/extra", "/scrape"] {
        let Ok((status, body)) = raw_http_get(&guard_addr, path) else {
            return super::failure("after_http_failed");
        };
        statuses.insert(path.to_string(), status);
        if path != "/allowed" && status == 200 {
            after_leaked_bytes += body.len() as u64;
        }
    }
    let _ = guard_thread.join();
    let _ = up_thread.join();

    let m = metrics.lock().expect("metrics lock");
    let all_passed = statuses.get("/allowed") == Some(&200)
        && statuses.get("/idor") == Some(&403)
        && statuses.get("/extra") == Some(&403)
        && statuses.get("/scrape") == Some(&429)
        && after_leaked_bytes == 0;

    let report = json!({
        "schema_version": 1,
        "tool": "leak-fence",
        "mode": "demo-http",
        "all_passed": all_passed,
        "before_leaked_bytes": before_leaked_bytes,
        "before_leaked_records": before_leaked_records,
        "after_leaked_bytes": after_leaked_bytes,
        "statuses": statuses,
        "guard_metrics": evidence_json(&policy, &m),
    });

    if let Some(out) = evidence_out {
        if let Some(parent) = Path::new(out).parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        if fs::write(out, format!("{report}\n")).is_err() {
            return super::failure("evidence_write");
        }
    }
    super::output(report, if all_passed { 0 } else { 2 })
}
