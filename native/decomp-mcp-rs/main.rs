//! Lightweight native Rust MCP stdio bridge & multicall CLI (`decomp-mcp-rs`).
//!
//! Zero external crates (~2ms startup, ~2 MB RSS vs ~700ms / 90 MB cold Python MCP).
//! Bridges Codex / MCP stdio JSON-RPC 2.0 directly to the already-warm dashboard daemon
//! over loopback HTTP/1.1 authenticated with `DECOMP_MCP_TOKEN`, so:
//!   - Solvers stay strictly read-only sandboxed (no shell tool required).
//!   - Every `rust_verify` hits the dashboard's warm `ReplayWorkerPool`, `compile_negative_fast`
//!     cache, and `decomp_cegar_rs` worker immediately.
//!   - Clicking "Update Tools" in the dashboard upgrades running solvers on their very next tool
//!     call without restarting Codex or interrupting in-flight LLM turns.

use std::collections::HashMap;
use std::env;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

fn json_escape(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    json_escape(s, &mut out);
    out
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn parse_string(b: &[u8], start: usize) -> Result<(String, usize), String> {
    if start >= b.len() || b[start] != b'"' {
        return Err("expected string".to_string());
    }
    let mut i = start + 1;
    let mut out = String::new();
    while i < b.len() {
        let c = b[i];
        if c == b'"' {
            return Ok((out, i + 1));
        }
        if c == b'\\' {
            i += 1;
            if i >= b.len() {
                return Err("unterminated escape".to_string());
            }
            match b[i] {
                b'"' => {
                    out.push('"');
                    i += 1;
                }
                b'\\' => {
                    out.push('\\');
                    i += 1;
                }
                b'/' => {
                    out.push('/');
                    i += 1;
                }
                b'b' => {
                    out.push('\x08');
                    i += 1;
                }
                b'f' => {
                    out.push('\x0c');
                    i += 1;
                }
                b'n' => {
                    out.push('\n');
                    i += 1;
                }
                b'r' => {
                    out.push('\r');
                    i += 1;
                }
                b't' => {
                    out.push('\t');
                    i += 1;
                }
                b'u' => {
                    if i + 5 > b.len() {
                        return Err("short \\u escape".to_string());
                    }
                    let hex = std::str::from_utf8(&b[i + 1..i + 5]).map_err(|e| e.to_string())?;
                    let code = u16::from_str_radix(hex, 16).map_err(|e| e.to_string())?;
                    i += 5;
                    if (0xD800..=0xDBFF).contains(&code)
                        && i + 6 <= b.len()
                        && b[i] == b'\\'
                        && b[i + 1] == b'u'
                    {
                        let hex2 = std::str::from_utf8(&b[i + 2..i + 6]).map_err(|e| e.to_string())?;
                        if let Ok(low) = u16::from_str_radix(hex2, 16) {
                            if (0xDC00..=0xDFFF).contains(&low) {
                                let cp = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                if let Some(ch) = char::from_u32(cp) {
                                    out.push(ch);
                                }
                                i += 6;
                                continue;
                            }
                        }
                    }
                    if let Some(ch) = char::from_u32(code as u32) {
                        out.push(ch);
                    }
                }
                other => {
                    out.push(other as char);
                    i += 1;
                }
            }
        } else {
            let s = std::str::from_utf8(&b[i..]).map_err(|e| e.to_string())?;
            let ch = s.chars().next().ok_or_else(|| "eof".to_string())?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Err("unterminated string".to_string())
}

fn skip_json_value(b: &[u8], start: usize) -> Result<usize, String> {
    let i = skip_ws(b, start);
    if i >= b.len() {
        return Err("unexpected eof".to_string());
    }
    match b[i] {
        b'"' => {
            let mut j = i + 1;
            while j < b.len() {
                if b[j] == b'\\' {
                    j += 2;
                    continue;
                }
                if b[j] == b'"' {
                    return Ok(j + 1);
                }
                j += 1;
            }
            Err("unterminated string".to_string())
        }
        b'{' => {
            let mut j = skip_ws(b, i + 1);
            if j < b.len() && b[j] == b'}' {
                return Ok(j + 1);
            }
            loop {
                j = skip_ws(b, j);
                j = skip_json_value(b, j)?;
                j = skip_ws(b, j);
                if j >= b.len() || b[j] != b':' {
                    return Err("expected ':'".to_string());
                }
                j = skip_json_value(b, j + 1)?;
                j = skip_ws(b, j);
                if j < b.len() && b[j] == b',' {
                    j += 1;
                    continue;
                }
                if j < b.len() && b[j] == b'}' {
                    return Ok(j + 1);
                }
                return Err("expected ',' or '}'".to_string());
            }
        }
        b'[' => {
            let mut j = skip_ws(b, i + 1);
            if j < b.len() && b[j] == b']' {
                return Ok(j + 1);
            }
            loop {
                j = skip_json_value(b, j)?;
                j = skip_ws(b, j);
                if j < b.len() && b[j] == b',' {
                    j += 1;
                    continue;
                }
                if j < b.len() && b[j] == b']' {
                    return Ok(j + 1);
                }
                return Err("expected ',' or ']'".to_string());
            }
        }
        _ => {
            let mut j = i;
            while j < b.len() && !matches!(b[j], b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b']')
            {
                j += 1;
            }
            if j == i {
                return Err("empty primitive".to_string());
            }
            Ok(j)
        }
    }
}

/// Parse a top-level JSON object into raw JSON byte slices per key (lossless!).
fn parse_object_raw(s: &str) -> Result<HashMap<String, String>, String> {
    let b = s.as_bytes();
    let mut i = skip_ws(b, 0);
    if i >= b.len() || b[i] != b'{' {
        return Err("expected '{'".to_string());
    }
    i = skip_ws(b, i + 1);
    let mut map = HashMap::new();
    if i < b.len() && b[i] == b'}' {
        return Ok(map);
    }
    loop {
        i = skip_ws(b, i);
        let (key, next_i) = parse_string(b, i)?;
        i = skip_ws(b, next_i);
        if i >= b.len() || b[i] != b':' {
            return Err("expected ':'".to_string());
        }
        let val_start = skip_ws(b, i + 1);
        let val_end = skip_json_value(b, val_start)?;
        let raw = std::str::from_utf8(&b[val_start..val_end])
            .map_err(|e| e.to_string())?
            .trim()
            .to_string();
        map.insert(key, raw);
        i = skip_ws(b, val_end);
        if i < b.len() && b[i] == b',' {
            i += 1;
            continue;
        }
        if i < b.len() && b[i] == b'}' {
            return Ok(map);
        }
        return Err("expected ',' or '}'".to_string());
    }
}

fn unquote_raw(raw: &str) -> Option<String> {
    let b = raw.as_bytes();
    if b.first() == Some(&b'"') {
        parse_string(b, 0).ok().map(|(s, _)| s)
    } else {
        None
    }
}

struct BridgeConfig {
    host: String,
    port: u16,
    token: String,
    role: String,
    session: String,
    solver: String,
    targets_raw: String,
    ticket: String,
}

impl BridgeConfig {
    fn post_json(&self, path: &str, body: &str) -> Result<(u16, String), String> {
        let addr = format!("{}:{}", self.host, self.port);
        let mut stream = TcpStream::connect(&addr).map_err(|e| format!("connect {}: {}", addr, e))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nX-Decomp-MCP-Token: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            path,
            addr,
            self.token,
            body.len()
        );
        stream
            .write_all(req.as_bytes())
            .and_then(|_| stream.write_all(body.as_bytes()))
            .and_then(|_| stream.flush())
            .map_err(|e| format!("write error: {}", e))?;

        let mut resp = Vec::new();
        stream
            .read_to_end(&mut resp)
            .map_err(|e| format!("read error: {}", e))?;

        let header_end = resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| "malformed HTTP response".to_string())?;
        let head = std::str::from_utf8(&resp[..header_end]).map_err(|e| e.to_string())?;
        let status_line = head.lines().next().unwrap_or("");
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(500);
        let body_str =
            String::from_utf8_lossy(&resp[header_end + 4..]).into_owned();
        Ok((status, body_str))
    }

    fn base_fields(&self) -> String {
        format!(
            "\"role\":{},\"session\":{},\"solver\":{},\"targets\":{},\"ticket\":{}",
            json_quote(&self.role),
            json_quote(&self.session),
            json_quote(&self.solver),
            self.targets_raw,
            json_quote(&self.ticket),
        )
    }
}

fn parse_url(url: &str) -> Result<(String, u16), String> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .unwrap_or(url);
    let hostport = rest.split('/').next().unwrap_or(rest);
    if let Some((h, p)) = hostport.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| format!("invalid port in {}", url))?;
        Ok((h.to_string(), port))
    } else {
        Ok((hostport.to_string(), 80))
    }
}

fn write_msg(out: &mut impl Write, json_line: &str, lsp_framing: bool) -> io::Result<()> {
    if lsp_framing {
        write!(out, "Content-Length: {}\r\n\r\n{}", json_line.len(), json_line)?;
    } else {
        out.write_all(json_line.as_bytes())?;
        out.write_all(b"\n")?;
    }
    out.flush()
}

fn read_msg(reader: &mut BufReader<io::Stdin>) -> io::Result<Option<(String, bool)>> {
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Content-Length:") {
            let len = rest.trim().parse::<usize>().unwrap_or(0);
            // Drain remaining header lines until blank line
            loop {
                let mut hline = String::new();
                let hn = reader.read_line(&mut hline)?;
                if hn == 0 || hline.trim().is_empty() {
                    break;
                }
            }
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf)?;
            return Ok(Some((String::from_utf8_lossy(&buf).into_owned(), true)));
        }
        return Ok(Some((trimmed.to_string(), false)));
    }
}

fn handle_request(cfg: &BridgeConfig, msg: &str) -> Option<String> {
    let obj = match parse_object_raw(msg) {
        Ok(m) => m,
        Err(e) => {
            return Some(format!(
                r#"{{"jsonrpc":"2.0","id":null,"error":{{"code":-32700,"message":{}}}}}"#,
                json_quote(&format!("parse error: {}", e))
            ));
        }
    };
    let id_raw = obj.get("id").cloned();
    let method = obj
        .get("method")
        .and_then(|r| unquote_raw(r))
        .unwrap_or_default();

    // JSON-RPC notifications have no `id` and must NOT produce a response.
    let id = match id_raw {
        Some(i) if i != "null" => i,
        _ => return None,
    };

    match method.as_str() {
        "initialize" => {
            let proto = obj
                .get("params")
                .and_then(|p| parse_object_raw(p).ok())
                .and_then(|pm| pm.get("protocolVersion").and_then(|v| unquote_raw(v)))
                .unwrap_or_else(|| "2024-11-05".to_string());
            let body = format!("{{{}}}", cfg.base_fields());
            let instructions = match cfg.post_json("/mcp/init", &body) {
                Ok((200, resp)) => parse_object_raw(&resp)
                    .ok()
                    .and_then(|m| m.get("instructions").and_then(|v| unquote_raw(v)))
                    .unwrap_or_else(|| "Use the supplied assignment packet. Submit only its targets.".to_string()),
                _ => "Use the supplied assignment packet. Submit only its targets.".to_string(),
            };
            Some(format!(
                r#"{{"jsonrpc":"2.0","id":{},"result":{{"protocolVersion":{},"capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"decomp-rust","version":"1.0.0"}},"instructions":{}}}}}"#,
                id,
                json_quote(&proto),
                json_quote(&instructions)
            ))
        }
        "ping" => Some(format!(r#"{{"jsonrpc":"2.0","id":{},"result":{{}}}}"#, id)),
        "tools/list" => {
            let body = format!("{{{}}}", cfg.base_fields());
            match cfg.post_json("/mcp/list", &body) {
                Ok((200, resp)) => Some(format!(
                    r#"{{"jsonrpc":"2.0","id":{},"result":{}}}"#,
                    id,
                    resp.trim()
                )),
                Ok((code, resp)) => Some(format!(
                    r#"{{"jsonrpc":"2.0","id":{},"error":{{"code":-32000,"message":{}}}}}"#,
                    id,
                    json_quote(&format!("HTTP {}: {}", code, resp.trim()))
                )),
                Err(e) => Some(format!(
                    r#"{{"jsonrpc":"2.0","id":{},"error":{{"code":-32000,"message":{}}}}}"#,
                    id,
                    json_quote(&e)
                )),
            }
        }
        "tools/call" => {
            let params_map = obj
                .get("params")
                .and_then(|p| parse_object_raw(p).ok())
                .unwrap_or_default();
            let tool_name = params_map
                .get("name")
                .and_then(|v| unquote_raw(v))
                .unwrap_or_default();
            let args_raw = params_map
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| "{}".to_string());
            let body = format!(
                "{{{base},\"name\":{name},\"arguments\":{args}}}",
                base = cfg.base_fields(),
                name = json_quote(&tool_name),
                args = args_raw
            );
            match cfg.post_json("/mcp/call", &body) {
                Ok((200, resp)) => {
                    // Dashboard returns {"ok": true|false, "result": <any>, "error": "..."}
                    let parsed = parse_object_raw(&resp).ok();
                    let is_err = parsed
                        .as_ref()
                        .and_then(|m| m.get("ok"))
                        .map(|v| v == "false")
                        .unwrap_or(false);
                    let text_payload = if is_err {
                        parsed
                            .as_ref()
                            .and_then(|m| m.get("error").and_then(|v| unquote_raw(v)))
                            .unwrap_or_else(|| resp.trim().to_string())
                    } else {
                        parsed
                            .as_ref()
                            .and_then(|m| m.get("result").cloned())
                            .unwrap_or_else(|| resp.trim().to_string())
                    };
                    Some(format!(
                        r#"{{"jsonrpc":"2.0","id":{},"result":{{"content":[{{"type":"text","text":{}}}],"isError":{}}}}}"#,
                        id,
                        json_quote(&text_payload),
                        if is_err { "true" } else { "false" }
                    ))
                }
                Ok((code, resp)) => Some(format!(
                    r#"{{"jsonrpc":"2.0","id":{},"result":{{"content":[{{"type":"text","text":{}}}],"isError":true}}}}"#,
                    id,
                    json_quote(&format!("Dashboard MCP HTTP {}: {}", code, resp.trim()))
                )),
                Err(e) => Some(format!(
                    r#"{{"jsonrpc":"2.0","id":{},"result":{{"content":[{{"type":"text","text":{}}}],"isError":true}}}}"#,
                    id,
                    json_quote(&format!("Dashboard MCP bridge error: {}", e))
                )),
            }
        }
        _ => Some(format!(
            r#"{{"jsonrpc":"2.0","id":{},"error":{{"code":-32601,"message":{}}}}}"#,
            id,
            json_quote(&format!("Method not found: {}", method))
        )),
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut url = env::var("DECOMP_MCP_URL").unwrap_or_default();
    let mut role = "solver".to_string();
    let mut session = format!("pid-{}", std::process::id());
    let mut cli_tool: Option<String> = None;
    let mut cli_args = "{}".to_string();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("Usage: decomp-mcp-rs --url http://127.0.0.1:<port> --role <role> [--session <id>] [--cli <tool> [json_args]]");
                std::process::exit(0);
            }
            "--url" if i + 1 < args.len() => {
                url = args[i + 1].clone();
                i += 2;
            }
            "--role" if i + 1 < args.len() => {
                role = args[i + 1].clone();
                i += 2;
            }
            "--session" if i + 1 < args.len() => {
                session = args[i + 1].clone();
                i += 2;
            }
            "--cli" if i + 1 < args.len() => {
                cli_tool = Some(args[i + 1].clone());
                if i + 2 < args.len() && !args[i + 2].starts_with("--") {
                    cli_args = args[i + 2].clone();
                    i += 3;
                } else {
                    i += 2;
                }
            }
            _ => {
                i += 1;
            }
        }
    }

    if url.is_empty() {
        eprintln!("decomp-mcp-rs: missing --url or DECOMP_MCP_URL");
        std::process::exit(2);
    }
    let (host, port) = match parse_url(&url) {
        Ok(hp) => hp,
        Err(e) => {
            eprintln!("decomp-mcp-rs: {}", e);
            std::process::exit(2);
        }
    };
    let targets_env = env::var("DECOMP_TARGETS").unwrap_or_else(|_| "[]".to_string());
    let targets_raw = if targets_env.trim().starts_with('[') {
        targets_env.trim().to_string()
    } else {
        "[]".to_string()
    };
    let cfg = BridgeConfig {
        host,
        port,
        token: env::var("DECOMP_MCP_TOKEN").unwrap_or_default(),
        role,
        session,
        solver: env::var("DECOMP_SOLVER").unwrap_or_default(),
        targets_raw,
        ticket: env::var("DECOMP_TICKET").unwrap_or_default(),
    };

    // Direct CLI invocation mode for scripts/humans: `decomp-mcp-rs --url ... --cli rust_status '{}'`
    if let Some(tool) = cli_tool {
        let body = format!(
            "{{{base},\"name\":{name},\"arguments\":{args}}}",
            base = cfg.base_fields(),
            name = json_quote(&tool),
            args = cli_args
        );
        match cfg.post_json("/mcp/call", &body) {
            Ok((200, resp)) => {
                println!("{}", resp.trim());
                std::process::exit(0);
            }
            Ok((code, resp)) => {
                eprintln!("HTTP {}: {}", code, resp.trim());
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("{}", e);
                std::process::exit(1);
            }
        }
    }

    // Standard MCP JSON-RPC 2.0 over stdio
    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin);
    let stdout = io::stdout();
    let mut out = stdout.lock();

    while let Ok(Some((msg, lsp_framing))) = read_msg(&mut reader) {
        if let Some(reply) = handle_request(&cfg, &msg) {
            if write_msg(&mut out, &reply, lsp_framing).is_err() {
                break;
            }
        }
    }
}
