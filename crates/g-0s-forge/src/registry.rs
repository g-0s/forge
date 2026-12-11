use crate::crypto::{dev_pubkey_hex, from_hex, sha256_bytes, sign_bytes, to_hex, verify_bytes};
use g_0s_abi::ABI_SCHEMA_HASH;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};

/// Publishes signed ELF binaries + detached Ed25519 signatures + manifest into `<root>/pkg/`.
pub fn publish_registry(
    workspace_root: &Path,
    registry_root: &Path,
    version: &str,
) -> Result<usize, String> {
    let mut published = 0usize;
    let pubkey_hex = dev_pubkey_hex();
    let mut index_entries = Vec::new();

    for arch in ["aarch64", "x86_64"] {
        let target = format!("{arch}-unknown-none");
        let items: Vec<(&str, PathBuf)> = vec![
            (
                "kernel",
                workspace_root.join(format!("kernel/target/{target}/release/g-0s-kernel")),
            ),
            (
                "g-0s-init",
                workspace_root.join(format!("base/target/{target}/release/g-0s-init")),
            ),
            (
                "drv-serial",
                workspace_root.join(format!("base/target/{target}/release/drv-serial")),
            ),
            (
                "drv-gop",
                workspace_root.join(format!("base/target/{target}/release/drv-gop")),
            ),
            (
                "drv-virtio-blk",
                workspace_root.join(format!("base/target/{target}/release/drv-virtio-blk")),
            ),
            (
                "drv-nvme",
                workspace_root.join(format!("base/target/{target}/release/drv-nvme")),
            ),
            (
                "drv-xhci",
                workspace_root.join(format!("base/target/{target}/release/drv-xhci")),
            ),
            (
                "svc-usb-core",
                workspace_root.join(format!("base/target/{target}/release/svc-usb-core")),
            ),
            (
                "drv-hid",
                workspace_root.join(format!("base/target/{target}/release/drv-hid")),
            ),
            (
                "ui-sbm",
                workspace_root.join(format!("base/target/{target}/release/ui-sbm")),
            ),
        ];

        for (name, src) in items {
            if !src.exists() {
                return Err(format!(
                    "missing built ELF {}: run Tier 0 first",
                    src.display()
                ));
            }
            let raw = fs::read(&src).map_err(|e| format!("read {}: {e}", src.display()))?;
            let hash = sha256_bytes(&raw);
            let (sig, _pk) = sign_bytes(&raw);
            let dir = registry_root
                .join("pkg")
                .join(arch)
                .join(name)
                .join(version);
            fs::create_dir_all(&dir).map_err(|e| format!("mkdir: {e}"))?;
            fs::write(dir.join(format!("{name}.elf")), &raw)
                .map_err(|e| format!("write elf: {e}"))?;
            fs::write(dir.join(format!("{name}.sig")), sig)
                .map_err(|e| format!("write sig: {e}"))?;
            let meta = format!(
                "{{\"name\":\"{}\",\"arch\":\"{}\",\"version\":\"{}\",\"bytes\":{},\"sha256\":\"{}\",\"sig\":\"{}\",\"pubkey\":\"ed25519:{}\",\"abi_schema_hash\":\"{:#x}\"}}\n",
                name, arch, version, raw.len(), to_hex(&hash), to_hex(&sig), pubkey_hex, ABI_SCHEMA_HASH
            );
            fs::write(dir.join("manifest.json"), &meta)
                .map_err(|e| format!("write manifest: {e}"))?;
            index_entries.push(meta.trim().to_string());
            published += 1;
        }
    }

    let index_json = format!("[\n  {}\n]\n", index_entries.join(",\n  "));
    fs::write(registry_root.join("pkg/index.json"), index_json)
        .map_err(|e| format!("write index.json: {e}"))?;
    Ok(published)
}

/// Minimal pure-std HTTP/1.1 static server for local 0SFS binary registry testing (`forge serve`).
pub fn serve_directory(root: &Path, port: u16) -> Result<(), String> {
    let addr = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&addr).map_err(|e| format!("bind {addr}: {e}"))?;
    println!(
        "{{\"event\":\"forge_serve\",\"status\":\"listening\",\"addr\":\"http://{addr}\",\"root\":\"{}\"}}",
        root.display()
    );
    for stream in listener.incoming().flatten() {
        let _ = handle_http_client(stream, root);
    }
    Ok(())
}

fn handle_http_client(mut stream: TcpStream, root: &Path) -> Result<(), String> {
    let mut req = [0u8; 2048];
    let n = stream.read(&mut req).map_err(|e| format!("read: {e}"))?;
    if n == 0 {
        return Ok(());
    }
    let text = String::from_utf8_lossy(&req[..n]);
    let first = text.lines().next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    if method != "GET" || raw_path.contains("..") {
        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
        return Ok(());
    }
    let rel = raw_path.trim_start_matches('/');
    let full = root.join(if rel.is_empty() { "index.html" } else { rel });
    match fs::read(&full) {
        Ok(body) => {
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(hdr.as_bytes());
            let _ = stream.write_all(&body);
        }
        Err(_) => {
            let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        }
    }
    Ok(())
}

/// Pure-std HTTP/1.1 GET client fetching a binary + detached signature and verifying SHA-256 + Ed25519.
pub fn fetch_verified_component(
    registry_url: &str,
    arch: &str,
    name: &str,
    version: &str,
    expected_sha256: Option<&str>,
    pinned_pubkey_hex: &str,
    cache_dir: &Path,
) -> Result<PathBuf, String> {
    let url = registry_url.trim_end_matches('/');
    let elf_bytes = http_get(&format!("{url}/{arch}/{name}/{version}/{name}.elf"))?;
    let sig_bytes = http_get(&format!("{url}/{arch}/{name}/{version}/{name}.sig"))?;
    if sig_bytes.len() != 64 {
        return Err(format!(
            "{name}: invalid signature length {}",
            sig_bytes.len()
        ));
    }

    let actual_sha = to_hex(&sha256_bytes(&elf_bytes));
    if let Some(exp) = expected_sha256 {
        if !exp.is_empty() && exp != actual_sha {
            return Err(format!(
                "{name}: sha256 mismatch (got {actual_sha}, expected {exp})"
            ));
        }
    }

    let pk_vec = from_hex(pinned_pubkey_hex)?;
    if pk_vec.len() != 32 {
        return Err("pinned pubkey must be 32 bytes".into());
    }
    let pk: [u8; 32] = pk_vec.try_into().map_err(|_| "pk slice")?;
    let sig: [u8; 64] = sig_bytes.try_into().map_err(|_| "sig slice")?;
    verify_bytes(&elf_bytes, &sig, &pk)?;

    fs::create_dir_all(cache_dir).map_err(|e| format!("mkdir cache: {e}"))?;
    let out = cache_dir.join(format!("{name}-{arch}-{version}.elf"));
    fs::write(&out, &elf_bytes).map_err(|e| format!("write cache: {e}"))?;
    Ok(out)
}

fn http_get(url: &str) -> Result<Vec<u8>, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("only http:// supported in local std client: {url}"))?;
    let (host_port, path) = rest
        .split_once('/')
        .map(|(h, p)| (h, format!("/{p}")))
        .unwrap_or((rest, "/".to_string()));
    let mut stream =
        TcpStream::connect(host_port).map_err(|e| format!("connect {host_port}: {e}"))?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write req: {e}"))?;
    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .map_err(|e| format!("read resp: {e}"))?;
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed HTTP response")?;
    let hdr = String::from_utf8_lossy(&resp[..split]);
    if !hdr.starts_with("HTTP/1.1 200") && !hdr.starts_with("HTTP/1.0 200") {
        return Err(format!(
            "HTTP error for {url}: {}",
            hdr.lines().next().unwrap_or("")
        ));
    }
    Ok(resp[split + 4..].to_vec())
}
