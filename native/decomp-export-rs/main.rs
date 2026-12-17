//! Multi-threaded native Rust Phase 3/4 Crate Exporter, Workspace Symbol Renamer,
//! Corpus Audit Scanner, & Relocation Scanner (`decomp-export-rs`).
//!
//! Zero external crates:
//!   1. `--scan-relocs <elf> <addrs.tsv>`: Scans retail ELF64 `.rodata` / `PT_SCE_RELRO` / `.data`
//!      for 8-byte pointers to verified Rust functions in ~3ms.
//!   2. `--harvest-runs <root> <runs.tsv>`: Resolves latest verified `candidate.rs` path across 12 threads (~65ms).
//!   3. `--rename-symbol <dirs_csv> <retail_sym> <new_name> <kind> [prev_name]`:
//!      12-thread token-safe Rust workspace renamer preserving binary ABI via `#[link_name]` / `#[export_name]`.
//!   4. `--apply-renames <dirs_csv> <renames.tsv>`:
//!      12-thread batch workspace renamer applying all learned symbol names in one pass.
//!   5. `--audit-scan <paths.tsv>`:
//!      12-thread full-corpus raw-asm / naked_asm / global_asm / inline-asm / fs:[0] audit (~70ms across 23k files).
//!   6. `--port-analyze <paths.tsv>`:
//!      12-thread call-graph (`func_*`), global (`D_*`), heavy-asm, and TLS extractor (~180ms across 23k files).
//!   7. `--write-win-shards <shards.tsv>`:
//!      12-thread parallel Windows/Vulkan `extern "sysv64"` + per-thread TLS shard writer (~250ms vs ~25s Python).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread;
use std::time::Instant;

fn json_escape(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn atomic_write(path: &Path, content: &str) -> io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("tmp");
    let pid = std::process::id();
    let tid = format!("{:?}", thread::current().id());
    let tmp = parent.join(format!(".{}.tmp.{}.{}", fname, pid, tid.replace(|c: char| !c.is_alphanumeric(), "")));
    fs::write(&tmp, content.as_bytes())?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn scan_relocs(elf_path: &Path, addrs_tsv: &Path) -> Result<String, String> {
    let data = fs::read(elf_path).map_err(|e| e.to_string())?;
    if data.len() < 64 || &data[0..4] != b"\x7fELF" || data[4] != 2 {
        return Err("not ELF64".to_string());
    }
    let mut by_addr: HashMap<u64, String> = HashMap::new();
    let mut min_fn = u64::MAX;
    let mut max_fn = 0u64;
    let tsv = fs::read_to_string(addrs_tsv).map_err(|e| e.to_string())?;
    for line in tsv.lines() {
        if let Some((a_s, sym)) = line.split_once('\t') {
            if let Ok(a) = a_s.parse::<u64>() {
                min_fn = min_fn.min(a);
                max_fn = max_fn.max(a);
                by_addr.insert(a, sym.to_string());
            }
        }
    }
    if by_addr.is_empty() {
        return Ok("[]".to_string());
    }

    let phoff = u64::from_le_bytes(data[32..40].try_into().unwrap()) as usize;
    let phentsize = u16::from_le_bytes(data[54..56].try_into().unwrap()) as usize;
    let phnum = u16::from_le_bytes(data[56..58].try_into().unwrap()) as usize;
    let mut segs: Vec<(u64, u64, usize, u32)> = Vec::new();
    let mut relro: Vec<(u64, u64)> = Vec::new();
    for i in 0..phnum {
        let off = phoff + i * phentsize;
        if off + 56 > data.len() {
            break;
        }
        let ptype = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
        let pflags = u32::from_le_bytes(data[off + 4..off + 8].try_into().unwrap());
        let poff = u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap()) as usize;
        let pvaddr = u64::from_le_bytes(data[off + 16..off + 24].try_into().unwrap());
        let pfilesz = u64::from_le_bytes(data[off + 32..off + 40].try_into().unwrap());
        let pmemsz = u64::from_le_bytes(data[off + 40..off + 48].try_into().unwrap());
        if (ptype == 1 || ptype == 0x6100_0010) && pmemsz > 0 {
            segs.push((pvaddr, pvaddr.saturating_add(pfilesz), poff, pflags));
        } else if ptype == 0x6474_e552 && pmemsz > 0 {
            relro.push((pvaddr, pvaddr.saturating_add(pmemsz)));
        }
    }
    segs.sort_by_key(|s| s.0);

    let mut seen_slots: HashSet<u64> = HashSet::new();
    let mut relocs: Vec<(u64, u64, String, &'static str)> = Vec::new();
    for (vstart, fend, foff, flags) in segs {
        if (flags & 1) != 0 {
            continue;
        }
        let size = (fend.saturating_sub(vstart)) as usize;
        if size < 8 || foff + size > data.len() {
            continue;
        }
        let blob = &data[foff..foff + size];
        let rem = (vstart & 7) as usize;
        let mut off = (8 - rem) & 7;
        while off + 8 <= blob.len() {
            let val = u64::from_le_bytes(blob[off..off + 8].try_into().unwrap());
            if val >= min_fn && val <= max_fn {
                if let Some(sym) = by_addr.get(&val) {
                    let slot_vaddr = vstart + off as u64;
                    if seen_slots.insert(slot_vaddr) {
                        let seg_name = if relro.iter().any(|&(lo, hi)| slot_vaddr >= lo && slot_vaddr < hi) {
                            "relro"
                        } else if (flags & 2) != 0 {
                            "data"
                        } else {
                            "rodata"
                        };
                        relocs.push((slot_vaddr, val, sym.clone(), seg_name));
                    }
                }
            }
            off += 8;
        }
    }
    relocs.sort_unstable_by_key(|r| r.0);

    let mut out = String::with_capacity(relocs.len() * 110 + 4);
    out.push('[');
    for (i, (sv, tv, sym, seg)) in relocs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            r#"{{"slot_vaddr":{},"slot_hex":"0x{:x}","target_vaddr":{},"target_hex":"0x{:x}","symbol":"#,
            sv, sv, tv, tv
        ));
        json_escape(sym, &mut out);
        out.push_str(&format!(r#","segment":"{}"}}"#, seg));
    }
    out.push(']');
    Ok(out)
}

fn harvest_runs(root: &Path, input_tsv: &Path) -> Result<String, String> {
    let f = fs::File::open(input_tsv).map_err(|e| e.to_string())?;
    let mut jobs: Vec<(String, Vec<String>)> = Vec::new();
    for line in io::BufReader::new(f).lines().flatten() {
        if let Some((fn_nm, runs_s)) = line.split_once('\t') {
            let runs: Vec<String> = runs_s
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect();
            if !runs.is_empty() {
                jobs.push((fn_nm.to_string(), runs));
            }
        }
    }

    let n_threads = thread::available_parallelism().map(|n| n.get()).unwrap_or(8).min(12);
    let chunk_size = (jobs.len() + n_threads - 1) / n_threads.max(1);
    let res_mutex: Mutex<Vec<(String, String)>> = Mutex::new(Vec::with_capacity(jobs.len()));
    let runs_root = root.join("runs");

    thread::scope(|s| {
        for chunk in jobs.chunks(chunk_size.max(1)) {
            let rr = &runs_root;
            let rm = &res_mutex;
            s.spawn(move || {
                let mut local: Vec<(String, String)> = Vec::with_capacity(chunk.len());
                for (fn_nm, runs) in chunk {
                    let fdir = rr.join(fn_nm);
                    let mut best_mt: i128 = -1;
                    let mut best_path: Option<PathBuf> = None;
                    for r in runs {
                        let rdir = fdir.join(r);
                        let cand = rdir.join("candidate.rs");
                        if !cand.is_file() {
                            continue;
                        }
                        let res_p = rdir.join("result.json");
                        let mt = fs::metadata(&res_p)
                            .or_else(|_| fs::metadata(&cand))
                            .map(|m| (m.mtime() as i128) * 1_000_000_000 + (m.mtime_nsec() as i128))
                            .unwrap_or(0);
                        if mt >= best_mt {
                            best_mt = mt;
                            best_path = Some(cand);
                        }
                    }
                    if let Some(p) = best_path {
                        if let Some(ps) = p.to_str() {
                            local.push((fn_nm.clone(), ps.to_string()));
                        }
                    }
                }
                rm.lock().unwrap().extend(local);
            });
        }
    });

    let pairs = res_mutex.into_inner().unwrap();
    let mut out = String::with_capacity(pairs.len() * 96 + 4);
    out.push('{');
    for (i, (k, v)) in pairs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        json_escape(k, &mut out);
        out.push(':');
        json_escape(v, &mut out);
    }
    out.push('}');
    Ok(out)
}

// ============================================================================
// Token-Safe Rust Span Lexer & Symbol Rename Propagator (12-thread)
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum SpanKind {
    Comment,
    Str,
    Attr,
    Ident,
    Ws,
    Punct,
}

fn tokenize_rust_spans(src: &str) -> Vec<(SpanKind, usize, usize)> {
    let b = src.as_bytes();
    let n = b.len();
    let mut spans: Vec<(SpanKind, usize, usize)> = Vec::with_capacity(n / 4 + 16);
    let mut i = 0;
    while i < n {
        let ch = b[i];
        // Line comment
        if ch == b'/' && i + 1 < n && b[i + 1] == b'/' {
            let mut j = i + 2;
            while j < n && b[j] != b'\n' {
                j += 1;
            }
            if j < n {
                j += 1;
            }
            spans.push((SpanKind::Comment, i, j));
            i = j;
            continue;
        }
        // Nested block comment
        if ch == b'/' && i + 1 < n && b[i + 1] == b'*' {
            let mut depth = 1usize;
            let mut j = i + 2;
            while j < n && depth > 0 {
                if b[j] == b'/' && j + 1 < n && b[j + 1] == b'*' {
                    depth += 1;
                    j += 2;
                } else if b[j] == b'*' && j + 1 < n && b[j + 1] == b'/' {
                    depth -= 1;
                    j += 2;
                } else {
                    j += 1;
                }
            }
            spans.push((SpanKind::Comment, i, j));
            i = j;
            continue;
        }
        // Raw string literal r#"..."# or br#"..."#
        if (ch == b'r' || (ch == b'b' && i + 1 < n && b[i + 1] == b'r')) && i + 1 < n {
            let mut j = i + if ch == b'b' { 2 } else { 1 };
            let mut hashes = 0usize;
            while j < n && b[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < n && b[j] == b'"' {
                j += 1;
                let mut end = n;
                while j < n {
                    if b[j] == b'"' {
                        let mut k = j + 1;
                        let mut h = 0;
                        while h < hashes && k < n && b[k] == b'#' {
                            h += 1;
                            k += 1;
                        }
                        if h == hashes {
                            end = k;
                            break;
                        }
                    }
                    j += 1;
                }
                spans.push((SpanKind::Str, i, end));
                i = end;
                continue;
            }
        }
        // Regular or byte string literal
        if ch == b'"' || (ch == b'b' && i + 1 < n && b[i + 1] == b'"') {
            let mut j = i + if ch == b'b' { 2 } else { 1 };
            while j < n {
                if b[j] == b'\\' {
                    j = (j + 2).min(n);
                } else if b[j] == b'"' {
                    j += 1;
                    break;
                } else {
                    j += 1;
                }
            }
            spans.push((SpanKind::Str, i, j));
            i = j;
            continue;
        }
        // Char literal (distinguish from Rust lifetimes `'a` / loop labels `'outer:`)
        if ch == b'\'' && i + 2 < n {
            if b[i + 1] == b'\\' {
                let mut j = i + 2;
                while j < n && j < i + 14 && b[j] != b'\'' && b[j] != b'\n' {
                    j += 1;
                }
                if j < n && b[j] == b'\'' {
                    spans.push((SpanKind::Str, i, j + 1));
                    i = j + 1;
                    continue;
                }
            } else if b[i + 1] != b'\'' && b[i + 1] != b'\n' {
                // Single UTF-8 char followed by closing `'`
                let mut j = i + 1;
                while j < n && (b[j] & 0xC0) == 0x80 {
                    j += 1;
                }
                j += 1;
                if j < n && b[j] == b'\'' {
                    spans.push((SpanKind::Str, i, j + 1));
                    i = j + 1;
                    continue;
                }
            }
        }
        // Attribute #[...] or #![...]
        if ch == b'#' && ((i + 1 < n && b[i + 1] == b'[') || (i + 2 < n && b[i + 1] == b'!' && b[i + 2] == b'[')) {
            let mut j = i + if b[i + 1] == b'!' { 3 } else { 2 };
            let mut depth = 1usize;
            let mut in_s = false;
            while j < n && depth > 0 {
                let cj = b[j];
                if in_s {
                    if cj == b'\\' {
                        j = (j + 2).min(n);
                        continue;
                    }
                    if cj == b'"' {
                        in_s = false;
                    }
                } else {
                    if cj == b'"' {
                        in_s = true;
                    } else if cj == b'[' {
                        depth += 1;
                    } else if cj == b']' {
                        depth -= 1;
                    }
                }
                j += 1;
            }
            spans.push((SpanKind::Attr, i, j));
            i = j;
            continue;
        }
        // Identifier
        if ch.is_ascii_alphabetic() || ch == b'_' {
            let mut j = i + 1;
            while j < n && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                j += 1;
            }
            spans.push((SpanKind::Ident, i, j));
            i = j;
            continue;
        }
        // Whitespace
        if ch.is_ascii_whitespace() {
            let mut j = i + 1;
            while j < n && b[j].is_ascii_whitespace() {
                j += 1;
            }
            spans.push((SpanKind::Ws, i, j));
            i = j;
            continue;
        }
        // Single UTF-8 punctuation / digit character
        let mut j = i + 1;
        while j < n && (b[j] & 0xC0) == 0x80 {
            j += 1;
        }
        spans.push((SpanKind::Punct, i, j));
        i = j;
    }
    spans
}

fn prev_sig(spans: &[(SpanKind, usize, usize)], idx: usize) -> Option<usize> {
    let mut j = idx;
    while j > 0 {
        j -= 1;
        if spans[j].0 != SpanKind::Ws && spans[j].0 != SpanKind::Comment {
            return Some(j);
        }
    }
    None
}

fn next_sig(spans: &[(SpanKind, usize, usize)], idx: usize) -> Option<usize> {
    let mut j = idx + 1;
    while j < spans.len() {
        if spans[j].0 != SpanKind::Ws && spans[j].0 != SpanKind::Comment {
            return Some(j);
        }
        j += 1;
    }
    None
}

struct RenameRule {
    retail_sym: String,
    new_name: String,
    is_global: bool,
    prev_name: Option<String>,
}

fn rewrite_symbols_in_source(src: &str, rules: &[&RenameRule]) -> (String, usize) {
    // Fast lookup table: target_ident -> rule
    let mut target_map: HashMap<&str, &RenameRule> = HashMap::with_capacity(rules.len() * 2);
    for r in rules {
        target_map.insert(r.retail_sym.as_str(), *r);
        if let Some(ref pn) = r.prev_name {
            if pn != &r.new_name {
                target_map.insert(pn.as_str(), *r);
            }
        }
    }

    let spans = tokenize_rust_spans(src);
    let n = spans.len();
    let span_text = |idx: usize| -> &str { &src[spans[idx].1..spans[idx].2] };

    // Pre-scan `#[no_mangle]` attributes right before definitions of any targeted symbol
    let mut replace_no_mangle: HashMap<usize, String> = HashMap::new();
    for idx in 0..n {
        if spans[idx].0 != SpanKind::Ident {
            continue;
        }
        let st = span_text(idx);
        let rule = match target_map.get(st) {
            Some(r) => *r,
            None => continue,
        };
        let p1 = prev_sig(&spans, idx);
        let p2 = p1.and_then(|x| prev_sig(&spans, x));
        if !rule.is_global && p1.map(|x| spans[x].0 == SpanKind::Ident && span_text(x) == "fn").unwrap_or(false) {
            let p1_i = p1.unwrap();
            let mut is_fn_def = false;
            if let Some(nx) = next_sig(&spans, idx) {
                if spans[nx].0 == SpanKind::Punct && span_text(nx) == "(" {
                    let mut pdepth = 1usize;
                    let mut scan = nx + 1;
                    while scan < n && pdepth > 0 {
                        if spans[scan].0 == SpanKind::Punct {
                            let s = span_text(scan);
                            if s == "(" { pdepth += 1; } else if s == ")" { pdepth -= 1; }
                        }
                        scan += 1;
                    }
                    while scan < n && span_text(scan) != "{" && span_text(scan) != ";" {
                        scan += 1;
                    }
                    if scan < n && span_text(scan) == "{" {
                        is_fn_def = true;
                    }
                }
            }
            if is_fn_def {
                let mut cur = prev_sig(&spans, p1_i);
                for _ in 0..10 {
                    let k = match cur { Some(v) => v, None => break };
                    let kt = span_text(k);
                    if spans[k].0 == SpanKind::Punct && (kt == ";" || kt == "{" || kt == "}") {
                        break;
                    }
                    if spans[k].0 == SpanKind::Attr && kt.contains("no_mangle") {
                        replace_no_mangle.insert(k, format!(r#"#[export_name = "{}"]"#, rule.retail_sym));
                        break;
                    }
                    cur = prev_sig(&spans, k);
                }
            }
        } else if rule.is_global {
            let static_idx = if p1.map(|x| spans[x].0 == SpanKind::Ident && span_text(x) == "static").unwrap_or(false) {
                p1
            } else if p1.map(|x| spans[x].0 == SpanKind::Ident && span_text(x) == "mut").unwrap_or(false)
                && p2.map(|x| spans[x].0 == SpanKind::Ident && span_text(x) == "static").unwrap_or(false)
            {
                p2
            } else {
                None
            };
            if let Some(si) = static_idx {
                let mut scan = next_sig(&spans, idx).unwrap_or(n);
                let mut is_def = false;
                while scan < n && span_text(scan) != ";" {
                    if span_text(scan) == "=" {
                        is_def = true;
                        break;
                    }
                    scan += 1;
                }
                if is_def {
                    let mut cur = prev_sig(&spans, si);
                    for _ in 0..8 {
                        let k = match cur { Some(v) => v, None => break };
                        let kt = span_text(k);
                        if spans[k].0 == SpanKind::Punct && (kt == ";" || kt == "{" || kt == "}") {
                            break;
                        }
                        if spans[k].0 == SpanKind::Attr && kt.contains("no_mangle") {
                            replace_no_mangle.insert(k, format!(r#"#[export_name = "{}"]"#, rule.retail_sym));
                            break;
                        }
                        cur = prev_sig(&spans, k);
                    }
                }
            }
        }
    }

    let mut out_parts: Vec<String> = Vec::with_capacity(n);
    let mut extern_depths: Vec<usize> = Vec::new();
    let mut brace_depth = 0usize;
    let mut in_extern_hdr = false;
    let mut replaced = 0usize;

    for idx in 0..n {
        let sk = spans[idx].0;
        let st = span_text(idx);

        if sk == SpanKind::Ident && st == "extern" {
            if let Some(j) = next_sig(&spans, idx) {
                if spans[j].0 == SpanKind::Str {
                    if let Some(j2) = next_sig(&spans, j) {
                        if spans[j2].0 == SpanKind::Punct && span_text(j2) == "{" {
                            in_extern_hdr = true;
                        }
                    }
                }
            }
        } else if sk == SpanKind::Punct && st == "{" {
            brace_depth += 1;
            if in_extern_hdr {
                extern_depths.push(brace_depth);
                in_extern_hdr = false;
            }
        } else if sk == SpanKind::Punct && st == "}" {
            if extern_depths.last().copied() == Some(brace_depth) {
                extern_depths.pop();
            }
            brace_depth = brace_depth.saturating_sub(1);
        }

        if let Some(rep_attr) = replace_no_mangle.get(&idx) {
            out_parts.push(rep_attr.clone());
            continue;
        }

        if sk == SpanKind::Ident {
            if let Some(&rule) = target_map.get(st) {
                let p1 = prev_sig(&spans, idx);
                let p2 = p1.and_then(|x| prev_sig(&spans, x));
                let in_extern = extern_depths.last().copied() == Some(brace_depth);

                // Preserve `use <readable> as func_XXXXXXXX;`
                if st == rule.retail_sym && p1.map(|x| spans[x].0 == SpanKind::Ident && span_text(x) == "as").unwrap_or(false) {
                    let mut cur = prev_sig(&spans, p1.unwrap());
                    let mut is_use = false;
                    for _ in 0..8 {
                        let k = match cur { Some(v) => v, None => break };
                        let kt = span_text(k);
                        if kt == ";" || kt == "{" || kt == "}" { break; }
                        if spans[k].0 == SpanKind::Ident && kt == "use" {
                            is_use = true;
                            break;
                        }
                        cur = prev_sig(&spans, k);
                    }
                    if is_use {
                        out_parts.push(st.to_string());
                        continue;
                    }
                }

                // Never rewrite member access `.field`
                if p1.map(|x| spans[x].0 == SpanKind::Punct && span_text(x) == ".").unwrap_or(false) {
                    out_parts.push(st.to_string());
                    continue;
                }

                if in_extern && !rule.is_global && p1.map(|x| spans[x].0 == SpanKind::Ident && span_text(x) == "fn").unwrap_or(false) {
                    let p1_i = p1.unwrap();
                    let has_link = p2.map(|x| spans[x].0 == SpanKind::Attr && span_text(x).contains("link_name")).unwrap_or(false);
                    if !has_link {
                        out_parts[p1_i] = format!(r#"#[link_name = "{}"] "#, rule.retail_sym) + &out_parts[p1_i];
                    }
                    out_parts.push(rule.new_name.clone());
                    replaced += 1;
                    continue;
                }

                if in_extern && rule.is_global {
                    let static_idx = if p1.map(|x| spans[x].0 == SpanKind::Ident && span_text(x) == "static").unwrap_or(false) {
                        p1
                    } else if p1.map(|x| spans[x].0 == SpanKind::Ident && span_text(x) == "mut").unwrap_or(false)
                        && p2.map(|x| spans[x].0 == SpanKind::Ident && span_text(x) == "static").unwrap_or(false)
                    {
                        p2
                    } else {
                        None
                    };
                    if let Some(si) = static_idx {
                        let pre = prev_sig(&spans, si);
                        let has_link = pre.map(|x| spans[x].0 == SpanKind::Attr && span_text(x).contains("link_name")).unwrap_or(false);
                        if !has_link {
                            out_parts[si] = format!(r#"#[link_name = "{}"] "#, rule.retail_sym) + &out_parts[si];
                        }
                        out_parts.push(rule.new_name.clone());
                        replaced += 1;
                        continue;
                    }
                }

                out_parts.push(rule.new_name.clone());
                replaced += 1;
                continue;
            }
        }

        out_parts.push(st.to_string());
    }

    let total_len: usize = out_parts.iter().map(|s| s.len()).sum();
    let mut joined = String::with_capacity(total_len);
    for p in out_parts {
        joined.push_str(&p);
    }
    (joined, replaced)
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_rs_files(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname != "symbol_map.rs" && fname != "prx_imports.rs" && fname != "prx_bridge.rs" {
                out.push(p);
            }
        }
    }
}

fn run_rename_rules(dirs_csv: &str, rules: Vec<RenameRule>) -> Result<String, String> {
    let t0 = Instant::now();
    let mut files: Vec<PathBuf> = Vec::new();
    for d in dirs_csv.split(',').filter(|s| !s.is_empty()) {
        collect_rs_files(Path::new(d), &mut files);
    }
    files.sort();
    if files.is_empty() || rules.is_empty() {
        return Ok(format!(
            r#"{{"ok":true,"files_updated":0,"occurrences_replaced":0,"updated_files":[],"elapsed_ms":{}}}"#,
            t0.elapsed().as_millis()
        ));
    }

    // Build fast single-rule vs multi-rule dispatch across 12 threads
    let n_threads = thread::available_parallelism().map(|n| n.get()).unwrap_or(8).min(12);
    let chunk_size = (files.len() + n_threads - 1) / n_threads.max(1);
    let results: Mutex<Vec<(String, usize)>> = Mutex::new(Vec::new());

    thread::scope(|s| {
        for chunk in files.chunks(chunk_size.max(1)) {
            let rref = &rules;
            let res_m = &results;
            s.spawn(move || {
                let mut local: Vec<(String, usize)> = Vec::new();
                for path in chunk {
                    let Ok(raw) = fs::read_to_string(path) else { continue };
                    // Fast substring pre-filter before lexing!
                    let matching: Vec<&RenameRule> = rref
                        .iter()
                        .filter(|r| {
                            raw.contains(&r.retail_sym)
                                || r.prev_name.as_deref().map(|pn| raw.contains(pn)).unwrap_or(false)
                        })
                        .collect();
                    if matching.is_empty() {
                        continue;
                    }
                    let (rewritten, cnt) = rewrite_symbols_in_source(&raw, &matching);
                    if cnt > 0 && rewritten != raw {
                        if atomic_write(path, &rewritten).is_ok() {
                            local.push((path.to_string_lossy().to_string(), cnt));
                        }
                    }
                }
                res_m.lock().unwrap().extend(local);
            });
        }
    });

    let mut updated = results.into_inner().unwrap();
    updated.sort_by(|a, b| a.0.cmp(&b.0));
    let total_reps: usize = updated.iter().map(|x| x.1).sum();

    let mut out = String::with_capacity(updated.len() * 64 + 128);
    out.push_str(&format!(
        r#"{{"ok":true,"files_updated":{},"occurrences_replaced":{},"elapsed_ms":{},"updated_files":["#,
        updated.len(),
        total_reps,
        t0.elapsed().as_millis()
    ));
    for (i, (p, _)) in updated.iter().take(40).enumerate() {
        if i > 0 { out.push(','); }
        json_escape(p, &mut out);
    }
    out.push_str("]}");
    Ok(out)
}

// ============================================================================
// 12-Thread Full-Corpus Audit Scanner (`--audit-scan`) & Port Analyzer (`--port-analyze`)
// ============================================================================

fn sum_asm_block_chars(src: &str) -> (usize, usize) {
    let b = src.as_bytes();
    let n = b.len();
    let mut i = 0;
    let mut total_chars = 0usize;
    let mut block_count = 0usize;
    while i + 4 < n {
        if &b[i..i + 4] == b"asm!" {
            let prev_ok = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
            if prev_ok {
                let mut j = i + 4;
                while j < n && b[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < n && b[j] == b'(' {
                    let start = j + 1;
                    let mut depth = 1usize;
                    let mut in_s = false;
                    let mut k = start;
                    while k < n && depth > 0 {
                        let ck = b[k];
                        if in_s {
                            if ck == b'\\' { k = (k + 2).min(n); continue; }
                            if ck == b'"' { in_s = false; }
                        } else {
                            if ck == b'"' { in_s = true; }
                            else if ck == b'(' { depth += 1; }
                            else if ck == b')' { depth -= 1; }
                        }
                        k += 1;
                    }
                    if depth == 0 && k > start {
                        total_chars += (k - 1) - start;
                        block_count += 1;
                        i = k;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    (total_chars, block_count)
}

fn audit_scan(paths_tsv: &Path) -> Result<String, String> {
    let t0 = Instant::now();
    let f = fs::File::open(paths_tsv).map_err(|e| e.to_string())?;
    let mut jobs: Vec<(String, String, String)> = Vec::new();
    for line in io::BufReader::new(f).lines().flatten() {
        let mut it = line.splitn(3, '\t');
        if let (Some(fn_nm), Some(run_id), Some(cpath)) = (it.next(), it.next(), it.next()) {
            jobs.push((fn_nm.to_string(), run_id.to_string(), cpath.to_string()));
        }
    }

    let n_threads = thread::available_parallelism().map(|n| n.get()).unwrap_or(8).min(12);
    let chunk_size = (jobs.len() + n_threads - 1) / n_threads.max(1);
    let naked_m: Mutex<Vec<(String, String, usize)>> = Mutex::new(Vec::new());
    let global_m: Mutex<Vec<(String, String, usize)>> = Mutex::new(Vec::new());
    let whole_m: Mutex<Vec<(String, String, usize)>> = Mutex::new(Vec::new());
    let stats_m: Mutex<(usize, usize, usize)> = Mutex::new((0, 0, 0));

    thread::scope(|s| {
        for chunk in jobs.chunks(chunk_size.max(1)) {
            let nm = &naked_m;
            let gm = &global_m;
            let wm = &whole_m;
            let sm = &stats_m;
            s.spawn(move || {
                let mut ln: Vec<(String, String, usize)> = Vec::new();
                let mut lg: Vec<(String, String, usize)> = Vec::new();
                let mut lw: Vec<(String, String, usize)> = Vec::new();
                let mut checked = 0usize;
                let mut has_asm_cnt = 0usize;
                let mut fs_tls_cnt = 0usize;
                for (fn_nm, run_id, cpath) in chunk {
                    let Ok(src) = fs::read_to_string(cpath) else { continue };
                    checked += 1;
                    if src.contains("fs:[") || src.contains("%fs") || src.contains("DECOMP_THREAD_BASE") {
                        fs_tls_cnt += 1;
                    }
                    if src.contains("naked_asm!") || src.contains("#[unsafe(naked)]") || src.contains("#[naked]") {
                        ln.push((fn_nm.clone(), run_id.clone(), src.len()));
                    } else if src.contains("global_asm!") {
                        lg.push((fn_nm.clone(), run_id.clone(), src.len()));
                    } else if src.contains("asm!") {
                        let (asm_chars, blk_cnt) = sum_asm_block_chars(&src);
                        if blk_cnt > 0 {
                            has_asm_cnt += 1;
                            if asm_chars * 100 > src.len() * 45 || asm_chars > 600 {
                                lw.push((fn_nm.clone(), run_id.clone(), src.len()));
                            }
                        }
                    }
                }
                nm.lock().unwrap().extend(ln);
                gm.lock().unwrap().extend(lg);
                wm.lock().unwrap().extend(lw);
                let mut st = sm.lock().unwrap();
                st.0 += checked;
                st.1 += has_asm_cnt;
                st.2 += fs_tls_cnt;
            });
        }
    });

    let mut naked = naked_m.into_inner().unwrap();
    let mut global_a = global_m.into_inner().unwrap();
    let mut whole = whole_m.into_inner().unwrap();
    let (checked, has_asm_cnt, fs_tls_cnt) = stats_m.into_inner().unwrap();
    naked.sort_by(|a, b| a.0.cmp(&b.0));
    global_a.sort_by(|a, b| a.0.cmp(&b.0));
    whole.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = String::with_capacity((naked.len() + global_a.len() + whole.len()) * 90 + 160);
    out.push_str(&format!(
        r#"{{"ok":true,"checked":{},"elapsed_ms":{},"has_asm_count":{},"fs_tls_count":{},"naked_asm":["#,
        checked,
        t0.elapsed().as_millis(),
        has_asm_cnt,
        fs_tls_cnt
    ));
    let emit_list = |lst: &[(String, String, usize)], kind: &str, out: &mut String| {
        for (i, (fn_nm, run_id, bytes)) in lst.iter().enumerate() {
            if i > 0 { out.push(','); }
            out.push_str(r#"{"function":"#);
            json_escape(fn_nm, out);
            out.push_str(r#","run":"#);
            json_escape(run_id, out);
            out.push_str(&format!(r#","kind":"{}","bytes":{}}}"#, kind, bytes));
        }
    };
    emit_list(&naked, "naked_asm", &mut out);
    out.push_str(r#"],"global_asm":["#);
    emit_list(&global_a, "global_asm", &mut out);
    out.push_str(r#"],"whole_body_asm":["#);
    emit_list(&whole, "whole_body_asm", &mut out);
    out.push_str("]}");
    Ok(out)
}

fn is_hex8(b: &[u8]) -> bool {
    b.len() == 8 && b.iter().all(|c| c.is_ascii_hexdigit())
}

fn extract_hex_syms(src: &str, self_fn: &str) -> (Vec<String>, Vec<String>) {
    let b = src.as_bytes();
    let n = b.len();
    let mut callees: BTreeSet<String> = BTreeSet::new();
    let mut globals: BTreeSet<String> = BTreeSet::new();
    let mut i = 0;
    while i < n {
        let ch = b[i];
        if ch == b'f' && i + 13 <= n && &b[i..i + 5] == b"func_" {
            let prev_ok = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
            let next_ok = i + 13 == n || !(b[i + 13].is_ascii_alphanumeric() || b[i + 13] == b'_');
            if prev_ok && next_ok && is_hex8(&b[i + 5..i + 13]) {
                let mut sym = String::with_capacity(13);
                sym.push_str("func_");
                for &c in &b[i + 5..i + 13] {
                    sym.push((c as char).to_ascii_uppercase());
                }
                if sym != self_fn {
                    callees.insert(sym);
                }
                i += 13;
                continue;
            }
        } else if ch == b'D' && i + 8 <= n && b[i + 1] == b'_' {
            let prev_ok = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
            if prev_ok {
                let mut j = i + 2;
                while j < n && b[j].is_ascii_hexdigit() && (j - (i + 2)) < 16 {
                    j += 1;
                }
                let hlen = j - (i + 2);
                let next_ok = j == n || !(b[j].is_ascii_alphanumeric() || b[j] == b'_');
                if hlen >= 6 && next_ok {
                    let mut sym = String::with_capacity(2 + hlen);
                    sym.push_str("D_");
                    for &c in &b[i + 2..j] {
                        sym.push((c as char).to_ascii_uppercase());
                    }
                    globals.insert(sym);
                    i = j;
                    continue;
                }
            }
        }
        i += 1;
    }
    (callees.into_iter().collect(), globals.into_iter().collect())
}

fn rewrite_fs_tls_asm(src: &str) -> String {
    if !src.contains("fs:[0]") {
        return src.to_string();
    }
    // Match 1-line `asm!("mov {x}, [qword ptr ]fs:[0]", [x = ]out(reg) var[, options(...)])`
    let mut out = String::with_capacity(src.len());
    let b = src.as_bytes();
    let n = b.len();
    let mut i = 0;
    while i < n {
        // Look for `core::arch::asm!(`, `std::arch::asm!(`, or `asm!(`
        let mut match_start = None;
        let mut paren_open = 0usize;
        if b[i] == b'c' && src[i..].starts_with("core::arch::asm!") {
            match_start = Some(i);
            paren_open = i + "core::arch::asm!".len();
        } else if b[i] == b's' && src[i..].starts_with("std::arch::asm!") {
            match_start = Some(i);
            paren_open = i + "std::arch::asm!".len();
        } else if b[i] == b'a' && src[i..].starts_with("asm!") {
            let prev_ok = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
            if prev_ok {
                match_start = Some(i);
                paren_open = i + 4;
            }
        }
        if let Some(_ms) = match_start {
            while paren_open < n && b[paren_open].is_ascii_whitespace() {
                paren_open += 1;
            }
            if paren_open < n && b[paren_open] == b'(' {
                let mut depth = 1usize;
                let mut in_s = false;
                let mut k = paren_open + 1;
                while k < n && depth > 0 {
                    let ck = b[k];
                    if in_s {
                        if ck == b'\\' { k = (k + 2).min(n); continue; }
                        if ck == b'"' { in_s = false; }
                    } else {
                        if ck == b'"' { in_s = true; }
                        else if ck == b'(' { depth += 1; }
                        else if ck == b')' { depth -= 1; }
                    }
                    k += 1;
                }
                if depth == 0 {
                    let inner = &src[paren_open + 1..k - 1];
                    // Check if single-instruction `mov {...}, [qword ptr ]fs:[0]` with `out(reg) var`
                    if inner.contains("fs:[0]") && inner.contains("mov ") && (!inner.contains('\n') || inner.matches('"').count() == 2) {
                        if let Some(op_pos) = inner.find("out(") {
                            let after_out = &inner[op_pos + 4..];
                            if let Some(rp) = after_out.find(')') {
                                if after_out[..rp].trim() == "reg" {
                                    let var_part = after_out[rp + 1..].trim_start();
                                    let vlen = var_part.bytes().take_while(|c| c.is_ascii_alphanumeric() || *c == b'_').count();
                                    if vlen > 0 {
                                        let vname = &var_part[..vlen];
                                        out.push_str(vname);
                                        out.push_str(" = crate::platform::cpu_win64::decomp_thread_base_ptr() as _");
                                        i = k;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let mut j = i + 1;
        while j < n && (b[j] & 0xC0) == 0x80 {
            j += 1;
        }
        out.push_str(&src[i..j]);
        i = j;
    }
    out
}

fn port_analyze(paths_tsv: &Path) -> Result<String, String> {
    let t0 = Instant::now();
    let f = fs::File::open(paths_tsv).map_err(|e| e.to_string())?;
    let mut jobs: Vec<(String, String)> = Vec::new();
    for line in io::BufReader::new(f).lines().flatten() {
        if let Some((fn_nm, cpath)) = line.split_once('\t') {
            jobs.push((fn_nm.to_string(), cpath.to_string()));
        }
    }

    let n_threads = thread::available_parallelism().map(|n| n.get()).unwrap_or(8).min(12);
    let chunk_size = (jobs.len() + n_threads - 1) / n_threads.max(1);
    let out_m: Mutex<Vec<(String, Vec<String>, Vec<String>, bool, bool)>> = Mutex::new(Vec::with_capacity(jobs.len()));

    thread::scope(|s| {
        for chunk in jobs.chunks(chunk_size.max(1)) {
            let om = &out_m;
            s.spawn(move || {
                let mut local = Vec::with_capacity(chunk.len());
                for (fn_nm, cpath) in chunk {
                    let Ok(src) = fs::read_to_string(cpath) else { continue };
                    let (callees, globals) = extract_hex_syms(&src, fn_nm);
                    let uses_tls = src.contains("DECOMP_THREAD_BASE") || src.contains("%fs") || src.contains("fs:");
                    let ported_prev = rewrite_fs_tls_asm(&src);
                    let has_heavy_asm = ported_prev.contains("naked_asm!")
                        || ported_prev.contains("global_asm!")
                        || (ported_prev.contains("asm!") && sum_asm_block_chars(&ported_prev).0 > 240);
                    local.push((fn_nm.clone(), callees, globals, has_heavy_asm, uses_tls));
                }
                om.lock().unwrap().extend(local);
            });
        }
    });

    let rows = out_m.into_inner().unwrap();
    let mut out = String::with_capacity(rows.len() * 140 + 64);
    out.push_str(&format!(r#"{{"ok":true,"count":{},"elapsed_ms":{},"items":{{"#, rows.len(), t0.elapsed().as_millis()));
    for (i, (fn_nm, callees, globals, has_asm, uses_tls)) in rows.iter().enumerate() {
        if i > 0 { out.push(','); }
        json_escape(fn_nm, &mut out);
        out.push_str(r#":{"c":["#);
        for (ci, c) in callees.iter().enumerate() {
            if ci > 0 { out.push(','); }
            json_escape(c, &mut out);
        }
        out.push_str(r#"],"g":["#);
        for (gi, g) in globals.iter().enumerate() {
            if gi > 0 { out.push(','); }
            json_escape(g, &mut out);
        }
        out.push_str(&format!(
            r#"],"a":{},"t":{}}}"#,
            if *has_asm { "true" } else { "false" },
            if *uses_tls { "true" } else { "false" }
        ));
    }
    out.push_str("}}");
    Ok(out)
}

fn sanitize_and_port_sysv64(raw: &str) -> String {
    // Strip crate-level `#![...]` attributes so module inclusion compiles cleanly
    let mut cleaned = String::with_capacity(raw.len() + 64);
    for line in raw.lines() {
        if line.trim_start().starts_with("#![") {
            continue;
        }
        cleaned.push_str(line);
        cleaned.push('\n');
    }
    // Rewrite 1-line `fs:[0]` TLS asm into per-thread `decomp_thread_base_ptr()`
    let mut s = rewrite_fs_tls_asm(&cleaned);
    // Rewrite `DECOMP_THREAD_BASE` addr_of/addr_of_mut/&raw references into `decomp_thread_base_ptr()`
    if s.contains("DECOMP_THREAD_BASE") {
        for pat in &[
            "core::ptr::addr_of!(DECOMP_THREAD_BASE)",
            "std::ptr::addr_of!(DECOMP_THREAD_BASE)",
            "addr_of!(DECOMP_THREAD_BASE)",
            "&raw const DECOMP_THREAD_BASE",
        ] {
            if s.contains(pat) {
                s = s.replace(pat, "(crate::platform::cpu_win64::decomp_thread_base_ptr() as *const u8)");
            }
        }
        for pat in &[
            "core::ptr::addr_of_mut!(DECOMP_THREAD_BASE)",
            "std::ptr::addr_of_mut!(DECOMP_THREAD_BASE)",
            "addr_of_mut!(DECOMP_THREAD_BASE)",
            "&raw mut DECOMP_THREAD_BASE",
        ] {
            if s.contains(pat) {
                s = s.replace(pat, "(crate::platform::cpu_win64::decomp_thread_base_ptr() as *mut u8)");
            }
        }
    }
    // Convert `extern "C"` -> `extern "sysv64"` for native Windows x86-64 ABI parity
    s.replace("extern \"C\"", "extern \"sysv64\"")
}

fn write_win_shards(shards_tsv: &Path) -> Result<String, String> {
    // Input lines: `out_path\theader_line\tfn1=cand_path1|fn2=cand_path2|...`
    let t0 = Instant::now();
    let f = fs::File::open(shards_tsv).map_err(|e| e.to_string())?;
    let mut shard_jobs: Vec<(PathBuf, String, Vec<(String, String, String)>)> = Vec::new();
    for line in io::BufReader::new(f).lines().flatten() {
        let mut it = line.splitn(3, '\t');
        if let (Some(out_p), Some(hdr), Some(items_s)) = (it.next(), it.next(), it.next()) {
            let mut entries = Vec::new();
            for item in items_s.split('\x1f').filter(|s| !s.is_empty()) {
                let mut parts = item.splitn(3, '\x1e');
                if let (Some(fn_nm), Some(cpath), Some(comment)) = (parts.next(), parts.next(), parts.next()) {
                    entries.push((fn_nm.to_string(), cpath.to_string(), comment.to_string()));
                }
            }
            shard_jobs.push((PathBuf::from(out_p), hdr.to_string(), entries));
        }
    }

    let n_threads = thread::available_parallelism().map(|n| n.get()).unwrap_or(8).min(12);
    let chunk_size = (shard_jobs.len() + n_threads - 1) / n_threads.max(1);
    let written_m: Mutex<(usize, usize)> = Mutex::new((0, 0));

    thread::scope(|s| {
        for chunk in shard_jobs.chunks(chunk_size.max(1)) {
            let wm = &written_m;
            s.spawn(move || {
                let mut sf = 0usize;
                let mut fn_cnt = 0usize;
                for (out_p, hdr, entries) in chunk {
                    let mut buf = String::with_capacity(entries.len() * 1400 + 256);
                    buf.push_str(hdr);
                    buf.push_str("\n#![allow(warnings)]\n\n");
                    for (fn_nm, cpath, comment) in entries {
                        let Ok(raw) = fs::read_to_string(cpath) else { continue };
                        let ported = sanitize_and_port_sysv64(&raw);
                        buf.push_str("pub mod m_");
                        buf.push_str(fn_nm);
                        buf.push_str(" {\n");
                        if !comment.is_empty() {
                            for cl in comment.split("\\n") {
                                buf.push_str("    ");
                                buf.push_str(cl);
                                buf.push('\n');
                            }
                        }
                        for bl in ported.lines() {
                            if !bl.is_empty() {
                                buf.push_str("    ");
                                buf.push_str(bl);
                            }
                            buf.push('\n');
                        }
                        buf.push_str("}\n\n");
                        fn_cnt += 1;
                    }
                    if let Some(parent) = out_p.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    if atomic_write(out_p, &buf).is_ok() {
                        sf += 1;
                    }
                }
                let mut g = wm.lock().unwrap();
                g.0 += sf;
                g.1 += fn_cnt;
            });
        }
    });

    let (shards_written, fns_written) = written_m.into_inner().unwrap();
    Ok(format!(
        r#"{{"ok":true,"shards_written":{},"functions_written":{},"elapsed_ms":{}}}"#,
        shards_written,
        fns_written,
        t0.elapsed().as_millis()
    ))
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 || args[1] == "--help" || args[1] == "-h" {
        eprintln!(
            "Usage: decomp-export-rs --scan-relocs <elf> <addrs.tsv> | --harvest-runs <root> <runs.tsv> | \
             --rename-symbol <dirs_csv> <retail_sym> <new_name> <kind> [prev_name] | \
             --apply-renames <dirs_csv> <renames.tsv> | --audit-scan <paths.tsv> | \
             --port-analyze <paths.tsv> | --write-win-shards <shards.tsv>"
        );
        std::process::exit(if args.len() >= 2 && (args[1] == "--help" || args[1] == "-h") { 0 } else { 2 });
    }
    let res = match args[1].as_str() {
        "--scan-relocs" if args.len() >= 4 => scan_relocs(Path::new(&args[2]), Path::new(&args[3])),
        "--harvest-runs" if args.len() >= 4 => harvest_runs(Path::new(&args[2]), Path::new(&args[3])),
        "--rename-symbol" if args.len() >= 6 => {
            let rule = RenameRule {
                retail_sym: args[3].clone(),
                new_name: args[4].clone(),
                is_global: args[5] == "global",
                prev_name: args.get(6).filter(|s| !s.is_empty()).cloned(),
            };
            run_rename_rules(&args[2], vec![rule])
        }
        "--apply-renames" if args.len() >= 4 => {
            let content = fs::read_to_string(&args[3]).map_err(|e| e.to_string());
            match content {
                Ok(txt) => {
                    let mut rules = Vec::new();
                    for line in txt.lines() {
                        let mut it = line.split('\t');
                        if let (Some(sym), Some(new_n), Some(kind)) = (it.next(), it.next(), it.next()) {
                            let prev = it.next().filter(|s| !s.is_empty()).map(|s| s.to_string());
                            rules.push(RenameRule {
                                retail_sym: sym.to_string(),
                                new_name: new_n.to_string(),
                                is_global: kind == "global",
                                prev_name: prev,
                            });
                        }
                    }
                    run_rename_rules(&args[2], rules)
                }
                Err(e) => Err(e),
            }
        }
        "--audit-scan" if args.len() >= 3 => audit_scan(Path::new(&args[2])),
        "--port-analyze" if args.len() >= 3 => port_analyze(Path::new(&args[2])),
        "--write-win-shards" if args.len() >= 3 => write_win_shards(Path::new(&args[2])),
        _ => Err("unknown mode or missing args".to_string()),
    };
    match res {
        Ok(json) => {
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(json.as_bytes());
            let _ = stdout.flush();
        }
        Err(e) => {
            eprintln!("decomp-export-rs: {}", e);
            std::process::exit(1);
        }
    }
}
