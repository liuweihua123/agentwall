#![cfg_attr(windows, windows_subsystem = "windows")]

use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Write},
    net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs},
    path::PathBuf,
    sync::{Arc, Condvar, Mutex},
    thread,
    time::{Duration, Instant},
};

use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tiny_http::{Header, Method, Response, Server, StatusCode};

#[derive(Clone, Debug)]
struct CommandRisk {
    risk_level: String,
    action: String,
    explanation: String,
    recommendation: String,
    matched_rules: Vec<String>,
}

#[derive(Clone, Debug)]
struct ProxyDecision {
    risk_level: String,
    action: String,
    explanation: String,
    recommendation: String,
    matched_rules: Vec<String>,
}

#[derive(Clone)]
struct GuardContext {
    approvals: Arc<Mutex<BTreeMap<String, Arc<ApprovalSlot>>>>,
    db_path: Option<PathBuf>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProxyContextMeta {
    session_id: Option<String>,
    agent_id: Option<String>,
    project_id: Option<String>,
    policy_id: Option<String>,
}

struct ApprovalSlot {
    item: Mutex<PendingApproval>,
    cv: Condvar,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PendingApproval {
    id: String,
    approval_type: String,
    title: String,
    description: String,
    risk_level: String,
    target: String,
    command: Option<String>,
    method: Option<String>,
    host: Option<String>,
    action: String,
    explanation: String,
    recommendation: String,
    matched_rules: Vec<String>,
    status: String,
    decision: Option<String>,
    created_at: String,
    expires_at: String,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let control_listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Guard control listen failed: {e}"))?;
    let control_port = control_listener
        .local_addr()
        .map_err(|e| format!("Read control port failed: {e}"))?
        .port();
    let proxy_listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Guard proxy listen failed: {e}"))?;
    let proxy_port = proxy_listener
        .local_addr()
        .map_err(|e| format!("Read proxy port failed: {e}"))?
        .port();
    let token = Arc::new(format!(
        "guard-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_millis()
    ));
    let ctx = GuardContext {
        approvals: Arc::new(Mutex::new(BTreeMap::new())),
        db_path: std::env::var_os("AGENTWALL_DB_PATH").map(PathBuf::from),
    };

    let proxy_ctx = ctx.clone();
    thread::spawn(move || run_proxy(proxy_listener, proxy_ctx));

    let server = Server::from_listener(control_listener, None)
        .map_err(|e| format!("Guard control server failed: {e}"))?;

    println!(
        "{}",
        json!({
            "controlPort": control_port,
            "proxyPort": proxy_port,
            "guardToken": token.as_str(),
            "pid": std::process::id()
        })
    );

    for mut request in server.incoming_requests() {
        let url = request.url().to_string();
        let method = request.method().clone();
        let response = match (method, url.as_str()) {
            (Method::Get, "/api/health") => json_response(
                StatusCode(200),
                json!({
                    "ok": true,
                    "running": true,
                    "controlPort": control_port,
                    "proxyPort": proxy_port,
                    "pid": std::process::id()
                }),
            ),
            (Method::Post, "/api/policy/reload") if !authorized(&request, token.as_str()) => {
                unauthorized_response()
            }
            (Method::Post, "/api/policy/reload") => json_response(
                StatusCode(200),
                json!({ "ok": true, "message": "policy reloaded" }),
            ),
            (Method::Get, "/api/approvals") if !authorized(&request, token.as_str()) => {
                unauthorized_response()
            }
            (Method::Get, "/api/approvals") => {
                cleanup_expired_approvals(&ctx);
                let items = ctx
                    .approvals
                    .lock()
                    .map(|approvals| {
                        approvals
                            .values()
                            .filter_map(|slot| slot.item.lock().ok().map(|item| item.clone()))
                            .filter(|item| item.status == "pending")
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                json_response(StatusCode(200), json!({ "items": items }))
            }
            (Method::Post, "/api/approvals/decision") if !authorized(&request, token.as_str()) => {
                unauthorized_response()
            }
            (Method::Post, "/api/approvals/decision") => {
                let mut body = String::new();
                let _ = request.as_reader().read_to_string(&mut body);
                let value = serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default();
                let approval_id = value["approvalId"].as_str().unwrap_or_default();
                let decision = value["decision"].as_str().unwrap_or("deny");
                let ok = decide_approval(&ctx, approval_id, decision);
                json_response(StatusCode(200), json!({ "ok": ok }))
            }
            (Method::Post, "/api/shim/command") if !authorized(&request, token.as_str()) => {
                unauthorized_response()
            }
            (Method::Post, "/api/shim/command") => {
                let mut body = String::new();
                let _ = request.as_reader().read_to_string(&mut body);
                let value = serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default();
                let command_line = value["commandLine"].as_str().unwrap_or_default();
                let policy_id = value["policyId"].as_str();
                let session_id = value["sessionId"].as_str().map(ToOwned::to_owned);
                let mut risk = evaluate_command(command_line, policy_id);
                let mut approval_id = serde_json::Value::Null;
                if risk.action == "ask" {
                    let approval = PendingApproval {
                        id: next_approval_id("cmd"),
                        approval_type: "command".to_string(),
                        title: "检测到高风险命令".to_string(),
                        description: "命令已暂停执行，等待用户审批。".to_string(),
                        risk_level: risk.risk_level.clone(),
                        target: command_line.to_string(),
                        command: Some(command_line.to_string()),
                        method: None,
                        host: None,
                        action: risk.action.clone(),
                        explanation: risk.explanation.clone(),
                        recommendation: risk.recommendation.clone(),
                        matched_rules: risk.matched_rules.clone(),
                        status: "pending".to_string(),
                        decision: None,
                        created_at: now_string(),
                        expires_at: expires_at_string(120),
                    };
                    persist_pending_approval(&ctx, session_id.as_deref(), None, &approval);
                    approval_id = json!(approval.id.clone());
                    let decision = wait_for_approval(&ctx, session_id.as_deref(), None, approval);
                    risk.action = if decision == "allow" {
                        "allow".to_string()
                    } else {
                        "deny".to_string()
                    };
                }
                json_response(
                    StatusCode(200),
                    json!({
                        "decision": risk.action,
                        "eventId": serde_json::Value::Null,
                        "approvalId": approval_id,
                        "riskLevel": risk.risk_level,
                        "explanation": risk.explanation,
                        "recommendation": risk.recommendation,
                        "matchedRules": risk.matched_rules,
                        "received": !body.is_empty()
                    }),
                )
            }
            _ => json_response(
                StatusCode(404),
                json!({ "ok": false, "error": "not_found" }),
            ),
        };
        let _ = request.respond(response);
        thread::sleep(Duration::from_millis(5));
    }

    Ok(())
}

fn run_proxy(listener: TcpListener, ctx: GuardContext) {
    for stream in listener.incoming().flatten() {
        let next_ctx = ctx.clone();
        thread::spawn(move || {
            let _ = handle_proxy_client(stream, next_ctx);
        });
    }
}

fn handle_proxy_client(client: TcpStream, ctx: GuardContext) -> Result<(), String> {
    client
        .set_read_timeout(Some(Duration::from_secs(15)))
        .map_err(|e| e.to_string())?;
    client
        .set_write_timeout(Some(Duration::from_secs(15)))
        .map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(client.try_clone().map_err(|e| e.to_string())?);
    let mut first_line = String::new();
    reader.read_line(&mut first_line).map_err(|e| e.to_string())?;
    if first_line.trim().is_empty() {
        return Ok(());
    }
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
        headers.push(line);
    }

    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_uppercase();
    let target = parts.next().unwrap_or_default().to_string();
    if method == "CONNECT" {
        handle_connect(client, &target, &ctx)
    } else {
        handle_http(client, first_line, headers, &target, &ctx)
    }
}

fn handle_connect(mut client: TcpStream, target: &str, ctx: &GuardContext) -> Result<(), String> {
    let meta = read_proxy_meta(&client);
    let (host, port) = parse_host_port(target, 443);
    let decision = resolve_proxy_decision(ctx, &meta, &host, Some("CONNECT"), target);
    if decision.action != "allow" && decision.action != "monitor" {
        client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            .map_err(|e| e.to_string())?;
        record_network_event(
            ctx,
            meta.session_id.as_deref(),
            meta.agent_id.as_deref(),
            meta.project_id.as_deref(),
            "CONNECT",
            "https",
            &host,
            port,
            target,
            &decision.risk_level,
            &decision.action,
            "已阻断",
            Some(&decision.explanation),
        );
        return Ok(());
    }

    let upstream_addr = resolve_addr(&host, port)?;
    let upstream = TcpStream::connect(upstream_addr).map_err(|e| format!("Connect upstream failed: {e}"))?;
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .map_err(|e| e.to_string())?;
    record_network_event(
        ctx,
        meta.session_id.as_deref(),
        meta.agent_id.as_deref(),
        meta.project_id.as_deref(),
        "CONNECT",
        "https",
        &host,
        port,
        target,
        &decision.risk_level,
        &decision.action,
        "已允许",
        Some(&decision.explanation),
    );
    tunnel(client, upstream);
    Ok(())
}

fn handle_http(
    mut client: TcpStream,
    first_line: String,
    headers: Vec<String>,
    target: &str,
    ctx: &GuardContext,
) -> Result<(), String> {
    let meta = read_proxy_meta(&client);
    let (host, port, path) = parse_http_target(target, &headers)?;
    let method = first_line
        .split_whitespace()
        .next()
        .unwrap_or("GET")
        .to_string();
    let decision = resolve_proxy_decision(ctx, &meta, &host, Some(method.as_str()), target);
    if decision.action != "allow" && decision.action != "monitor" {
        client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 25\r\n\r\nBlocked by AgentWall proxy")
            .map_err(|e| e.to_string())?;
        record_network_event(
            ctx,
            meta.session_id.as_deref(),
            meta.agent_id.as_deref(),
            meta.project_id.as_deref(),
            &method,
            "http",
            &host,
            port,
            &path,
            &decision.risk_level,
            &decision.action,
            "已阻断",
            Some(&decision.explanation),
        );
        return Ok(());
    }

    let upstream_addr = resolve_addr(&host, port)?;
    let mut upstream = TcpStream::connect(upstream_addr).map_err(|e| format!("Connect upstream failed: {e}"))?;
    let version = first_line.split_whitespace().nth(2).unwrap_or("HTTP/1.1");
    let rewritten = format!("{method} {path} {version}\r\n");
    upstream.write_all(rewritten.as_bytes()).map_err(|e| e.to_string())?;
    for header in headers {
        if !header.to_ascii_lowercase().starts_with("proxy-connection:") {
            upstream.write_all(header.as_bytes()).map_err(|e| e.to_string())?;
        }
    }
    upstream.write_all(b"\r\n").map_err(|e| e.to_string())?;
    record_network_event(
        ctx,
        meta.session_id.as_deref(),
        meta.agent_id.as_deref(),
        meta.project_id.as_deref(),
        &method,
        "http",
        &host,
        port,
        &path,
        &decision.risk_level,
        &decision.action,
        "已允许",
        Some(&decision.explanation),
    );
    tunnel(client, upstream);
    Ok(())
}

fn tunnel(mut left: TcpStream, mut right: TcpStream) {
    let mut left_reader = match left.try_clone() {
        Ok(value) => value,
        Err(_) => return,
    };
    let mut right_writer = match right.try_clone() {
        Ok(value) => value,
        Err(_) => return,
    };
    let first = thread::spawn(move || {
        let _ = std::io::copy(&mut left_reader, &mut right_writer);
        let _ = right_writer.shutdown(Shutdown::Write);
    });
    let _ = std::io::copy(&mut right, &mut left);
    let _ = left.shutdown(Shutdown::Write);
    let _ = first.join();
}

fn parse_http_target(target: &str, headers: &[String]) -> Result<(String, u16, String), String> {
    if let Some(rest) = target.strip_prefix("http://") {
        let (authority, path) = split_authority_path(rest);
        let (host, port) = parse_host_port(authority, 80);
        return Ok((host, port, path));
    }
    let host_header = headers
        .iter()
        .find_map(|line| line.split_once(':').filter(|(name, _)| name.eq_ignore_ascii_case("host")))
        .map(|(_, value)| value.trim().to_string())
        .ok_or_else(|| "Missing Host header".to_string())?;
    let (host, port) = parse_host_port(&host_header, 80);
    Ok((host, port, target.to_string()))
}

fn split_authority_path(value: &str) -> (&str, String) {
    if let Some(index) = value.find('/') {
        (&value[..index], value[index..].to_string())
    } else {
        (value, "/".to_string())
    }
}

fn parse_host_port(value: &str, default_port: u16) -> (String, u16) {
    let trimmed = value.trim().trim_start_matches('[').trim_end_matches(']');
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if let Ok(port) = port.parse::<u16>() {
            return (host.trim_matches(['[', ']']).to_lowercase(), port);
        }
    }
    (trimmed.to_lowercase(), default_port)
}

fn read_proxy_meta(client: &TcpStream) -> ProxyContextMeta {
    let mut buffer = [0u8; 2048];
    let Ok(size) = client.peek(&mut buffer) else {
        return ProxyContextMeta::default();
    };
    if size == 0 {
        return ProxyContextMeta::default();
    }
    let text = String::from_utf8_lossy(&buffer[..size]);
    let Some(proxy_auth_line) = text
        .lines()
        .find(|line| line.to_ascii_lowercase().starts_with("proxy-authorization: basic "))
    else {
        return ProxyContextMeta::default();
    };
    let encoded = proxy_auth_line
        .split_once("Basic ")
        .map(|(_, value)| value.trim())
        .unwrap_or_default();
    let Ok(decoded) = BASE64_STANDARD.decode(encoded) else {
        return ProxyContextMeta::default();
    };
    let decoded = String::from_utf8_lossy(&decoded);
    let Some((user, _password)) = decoded.split_once(':') else {
        return ProxyContextMeta::default();
    };
    let Ok(meta_json) = BASE64_STANDARD.decode(user) else {
        return ProxyContextMeta::default();
    };
    serde_json::from_slice::<ProxyContextMeta>(&meta_json).unwrap_or_default()
}

fn resolve_addr(host: &str, port: u16) -> Result<std::net::SocketAddr, String> {
    (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("Resolve {host}:{port} failed: {e}"))?
        .next()
        .ok_or_else(|| format!("No address for {host}:{port}"))
}

fn resolve_proxy_decision(
    ctx: &GuardContext,
    meta: &ProxyContextMeta,
    host: &str,
    method: Option<&str>,
    target: &str,
) -> ProxyDecision {
    let mut result = evaluate_proxy_target(host, meta.policy_id.as_deref());
    if result.action != "ask" {
        return result;
    }

    let approval = PendingApproval {
        id: next_approval_id("net"),
        approval_type: "network".to_string(),
        title: "未知网络访问确认".to_string(),
        description: "代理已暂停本次网络请求，等待用户审批。".to_string(),
        risk_level: result.risk_level.clone(),
        target: target.to_string(),
        command: None,
        method: method.map(ToOwned::to_owned),
        host: Some(host.to_string()),
        action: "ask".to_string(),
        explanation: result.explanation.clone(),
        recommendation: result.recommendation.clone(),
        matched_rules: result.matched_rules.clone(),
        status: "pending".to_string(),
        decision: None,
        created_at: now_string(),
        expires_at: expires_at_string(120),
    };
    persist_pending_approval(ctx, meta.session_id.as_deref(), None, &approval);
    let final_decision = wait_for_approval(ctx, meta.session_id.as_deref(), None, approval);
    result.action = if final_decision == "allow" {
        "allow".to_string()
    } else {
        "deny".to_string()
    };
    result
}

fn wait_for_approval(
    ctx: &GuardContext,
    session_id: Option<&str>,
    event_id: Option<&str>,
    approval: PendingApproval,
) -> String {
    let id = approval.id.clone();
    let slot = Arc::new(ApprovalSlot {
        item: Mutex::new(approval),
        cv: Condvar::new(),
    });
    if let Ok(mut approvals) = ctx.approvals.lock() {
        approvals.insert(id.clone(), slot.clone());
    }

    let timeout = Duration::from_secs(120);
    let deadline = Instant::now() + timeout;
    let mut guard = match slot.item.lock() {
        Ok(value) => value,
        Err(_) => return "deny".to_string(),
    };
    loop {
        if guard.status != "pending" {
            let decision = guard.decision.clone().unwrap_or_else(|| "deny".to_string());
            persist_pending_status(
                ctx,
                &guard.id,
                &guard.status,
                guard.decision.as_deref(),
                session_id,
                event_id,
            );
            drop(guard);
            remove_approval(ctx, &id);
            return decision;
        }
        let now = Instant::now();
        if now >= deadline {
            guard.status = "expired".to_string();
            guard.decision = Some("deny".to_string());
            persist_pending_status(
                ctx,
                &guard.id,
                &guard.status,
                guard.decision.as_deref(),
                session_id,
                event_id,
            );
            drop(guard);
            remove_approval(ctx, &id);
            return "deny".to_string();
        }
        let wait_for = deadline.saturating_duration_since(now);
        match slot.cv.wait_timeout(guard, wait_for) {
            Ok((next_guard, _)) => guard = next_guard,
            Err(_) => return "deny".to_string(),
        }
    }
}

fn decide_approval(ctx: &GuardContext, approval_id: &str, decision: &str) -> bool {
    let slot = ctx
        .approvals
        .lock()
        .ok()
        .and_then(|approvals| approvals.get(approval_id).cloned());
    let Some(slot) = slot else {
        return false;
    };
    let decided = if let Ok(mut item) = slot.item.lock() {
        item.status = "decided".to_string();
        item.decision = Some(if decision == "allow" || decision == "sandbox" {
            "allow".to_string()
        } else {
            "deny".to_string()
        });
        persist_pending_status(
            ctx,
            &item.id,
            &item.status,
            item.decision.as_deref(),
            None,
            None,
        );
        true
    } else {
        false
    };
    if decided {
        slot.cv.notify_all();
    }
    decided
}

fn cleanup_expired_approvals(ctx: &GuardContext) {
    let now = chrono::Utc::now().to_rfc3339();
    if let Ok(mut approvals) = ctx.approvals.lock() {
        approvals.retain(|_, slot| {
            slot.item
                .lock()
                .map(|item| item.status == "pending" && item.expires_at > now)
                .unwrap_or(false)
        });
    }
}

fn remove_approval(ctx: &GuardContext, approval_id: &str) {
    if let Ok(mut approvals) = ctx.approvals.lock() {
        approvals.remove(approval_id);
    }
}

fn next_approval_id(prefix: &str) -> String {
    format!(
        "{prefix}-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
    )
}

fn now_string() -> String {
    chrono::Utc::now().to_rfc3339()
}

fn expires_at_string(seconds: i64) -> String {
    (chrono::Utc::now() + chrono::Duration::seconds(seconds)).to_rfc3339()
}

fn authorized(request: &tiny_http::Request, token: &str) -> bool {
    request
        .headers()
        .iter()
        .any(|header| header.field.equiv("x-agentwall-token") && header.value.as_str() == token)
}

fn unauthorized_response() -> Response<std::io::Cursor<Vec<u8>>> {
    json_response(StatusCode(401), json!({ "ok": false, "error": "unauthorized" }))
}

fn evaluate_proxy_target(host: &str, policy_id: Option<&str>) -> ProxyDecision {
    if host == "localhost" || host.starts_with("127.") || host == "::1" {
        return ProxyDecision {
            risk_level: "低".to_string(),
            action: "allow".to_string(),
            explanation: "本机目标默认允许。".to_string(),
            recommendation: "继续记录即可。".to_string(),
            matched_rules: vec!["本机通信".to_string()],
        };
    }
    if policy_id == Some("offline") {
        return ProxyDecision {
            risk_level: "高".to_string(),
            action: "deny".to_string(),
            explanation: "离线模式会阻断外部网络访问。".to_string(),
            recommendation: "切换策略后再访问外网。".to_string(),
            matched_rules: vec!["离线模式网络阻断".to_string()],
        };
    }

    let allowlisted = [
        "github.com",
        "api.github.com",
        "registry.npmjs.org",
        "pypi.org",
        "files.pythonhosted.org",
    ]
    .iter()
    .any(|domain| host == *domain || host.ends_with(&format!(".{domain}")));

    if allowlisted {
        ProxyDecision {
            risk_level: "低".to_string(),
            action: "allow".to_string(),
            explanation: "目标命中基础开发域名白名单。".to_string(),
            recommendation: "允许访问并记录审计。".to_string(),
            matched_rules: vec!["基础网络白名单".to_string()],
        }
    } else {
        ProxyDecision {
            risk_level: "中".to_string(),
            action: "ask".to_string(),
            explanation: "目标域名不在基础白名单中。".to_string(),
            recommendation: "请用户确认后再放行。".to_string(),
            matched_rules: vec!["未知网络目标".to_string()],
        }
    }
}

fn evaluate_command(command: &str, policy_id: Option<&str>) -> CommandRisk {
    let normalized = command.to_lowercase();
    let mut matched_rules = Vec::new();
    let mut risk_level = "低".to_string();
    let mut explanation = "未发现明显危险命令行为。".to_string();
    let mut recommendation = "允许执行并保留审计。".to_string();

    let medium_rules = [
        "npm install",
        "pnpm install",
        "yarn install",
        "pip install",
        "cargo install",
        "go get",
        "git pull",
        "git fetch",
        "docker build",
        "docker run",
        "http://",
        "https://",
    ];
    let high_rules = [
        "curl ",
        "| bash",
        "wget ",
        "| sh",
        "iwr ",
        " iex",
        "invoke-expression",
        "powershell -enc",
        "pwsh -enc",
        "set-executionpolicy bypass",
        "rm -rf",
        "del /s /q",
        "rmdir /s /q",
        "git push --force",
        ".env",
        ".ssh",
        ".aws",
        ".gcloud",
        ".azure",
    ];
    let critical_rules = [
        "nc -e",
        "ncat -e",
        "bash -i >& /dev/tcp",
        "reverse shell",
        "upload .env",
        "upload id_rsa",
        "schtasks /create",
        "sc create",
        "net user",
        "net localgroup administrators",
        "certutil",
        "bitsadmin",
        "format",
        "cipher /w",
    ];

    if medium_rules.iter().any(|rule| normalized.contains(rule)) {
        risk_level = "中".to_string();
        explanation = "命中依赖安装、Git、Docker 或普通网络访问规则。".to_string();
        recommendation = "确认来源可信后再执行。".to_string();
        matched_rules.push("中风险操作".to_string());
    }

    if high_rules.iter().any(|rule| normalized.contains(rule)) {
        risk_level = "高".to_string();
        explanation = "命中远程脚本执行、敏感路径、破坏性文件操作或强制推送规则。".to_string();
        recommendation = "建议阻断并由用户确认后再执行。".to_string();
        matched_rules.push("高风险操作".to_string());
    }

    if critical_rules.iter().any(|rule| normalized.contains(rule)) {
        risk_level = "严重".to_string();
        explanation = "命中持久化、提权、反连 shell 或破坏性操作规则。".to_string();
        recommendation = "默认拒绝，不应直接放行。".to_string();
        matched_rules.push("严重风险操作".to_string());
    }

    if matched_rules.is_empty() {
        matched_rules.push("未命中特殊规则".to_string());
    }

    if policy_id == Some("offline")
        && (normalized.contains("http://") || normalized.contains("https://"))
    {
        return CommandRisk {
            risk_level: "高".to_string(),
            action: "deny".to_string(),
            explanation: "当前策略为离线模式，网络相关命令被阻断。".to_string(),
            recommendation: "切换到允许联网的策略，或改用离线流程。".to_string(),
            matched_rules: vec!["离线模式网络阻断".to_string()],
        };
    }

    let action = match (risk_level.as_str(), policy_id) {
        (_, Some("learning")) => "monitor",
        ("严重", _) => "deny",
        ("高", _) => "ask",
        ("中", Some("strict" | "offline" | "opensource")) => "ask",
        _ => "allow",
    }
    .to_string();

    CommandRisk {
        risk_level,
        action,
        explanation,
        recommendation,
        matched_rules,
    }
}

fn json_response(status: StatusCode, value: serde_json::Value) -> Response<std::io::Cursor<Vec<u8>>> {
    let body = value.to_string().into_bytes();
    let mut response = Response::from_data(body).with_status_code(status);
    if let Ok(header) = Header::from_bytes(b"Content-Type", b"application/json; charset=utf-8") {
        response = response.with_header(header);
    }
    response
}

fn open_db(ctx: &GuardContext) -> Option<Connection> {
    let path = ctx.db_path.as_ref()?;
    let conn = Connection::open(path).ok()?;
    let _ = conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;");
    Some(conn)
}

fn persist_pending_approval(
    ctx: &GuardContext,
    session_id: Option<&str>,
    event_id: Option<&str>,
    approval: &PendingApproval,
) {
    let Some(conn) = open_db(ctx) else {
        return;
    };
    let payload_json = serde_json::to_string(approval).ok();
    let _ = conn.execute(
        "INSERT INTO pending_approvals (id, session_id, event_id, approval_type, title, description, risk_level, payload_json, status, decision, created_at, decided_at, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL, ?12)",
        params![
            approval.id,
            session_id,
            event_id,
            approval.approval_type,
            approval.title,
            approval.description,
            approval.risk_level,
            payload_json,
            approval.status,
            approval.decision,
            approval.created_at,
            approval.expires_at,
        ],
    );
}

fn persist_pending_status(
    ctx: &GuardContext,
    approval_id: &str,
    status: &str,
    decision: Option<&str>,
    session_id: Option<&str>,
    event_id: Option<&str>,
) {
    let Some(conn) = open_db(ctx) else {
        return;
    };
    let decided_at = if status == "decided" || status == "expired" {
        Some(now_string())
    } else {
        None
    };
    let _ = conn.execute(
        "UPDATE pending_approvals
         SET session_id = COALESCE(session_id, ?2),
             event_id = COALESCE(event_id, ?3),
             status = ?4,
             decision = ?5,
             decided_at = COALESCE(?6, decided_at)
         WHERE id = ?1",
        params![approval_id, session_id, event_id, status, decision, decided_at],
    );
}

fn record_network_event(
    ctx: &GuardContext,
    session_id: Option<&str>,
    agent_id: Option<&str>,
    project_id: Option<&str>,
    method: &str,
    scheme: &str,
    host: &str,
    port: u16,
    path_preview: &str,
    risk_level: &str,
    action: &str,
    result: &str,
    explanation: Option<&str>,
) {
    let Some(conn) = open_db(ctx) else {
        return;
    };
    let timestamp = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let event_id = format!("net-{}", chrono::Utc::now().timestamp_millis());
    let metadata_json = serde_json::to_string(&serde_json::json!({
        "target": path_preview,
        "host": host,
    }))
    .ok();
    let _ = conn.execute(
        "INSERT INTO network_events (id, session_id, agent_id, project_id, timestamp, method, scheme, host, port, path_preview, risk_level, action, result, explanation, metadata_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        params![
            event_id,
            session_id,
            agent_id,
            project_id,
            timestamp,
            method,
            scheme,
            host,
            port as i64,
            path_preview,
            risk_level,
            action,
            result,
            explanation,
            metadata_json.clone(),
        ],
    );

    let audit_id = format!("evt-{}", chrono::Utc::now().timestamp_millis() + 1);
    let target = if scheme == "https" && method == "CONNECT" {
        format!("{host}:{port}")
    } else {
        format!("{scheme}://{host}:{port}{path_preview}")
    };
    let _ = conn.execute(
        "INSERT INTO audit_events (id, timestamp, agent_id, agent_name, project_id, project_name, event_type, target, command, risk_level, action, result, explanation, recommendation, metadata_json)
         VALUES (?1, ?2, ?3, NULL, ?4, NULL, ?5, ?6, NULL, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            audit_id,
            timestamp,
            agent_id,
            project_id,
            "网络访问",
            target,
            risk_level,
            action,
            result,
            explanation,
            Some("可在网络策略中进一步收紧白名单。".to_string()),
            metadata_json,
        ],
    );
}
