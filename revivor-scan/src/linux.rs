use std::{
    collections::HashMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use rusqlite::Connection;
use serde_json::Value;

use crate::{make_finding, AdvisoryStore, Finding, ScanError};

#[derive(Clone, Debug)]
struct Socket {
    address: String,
    port: u16,
    inode: String,
    pid: Option<u32>,
}

pub(super) fn collect(root: &Path, store: &AdvisoryStore) -> Result<Vec<Finding>, ScanError> {
    let mut findings = Vec::new();
    scan_dpkg(store, &mut findings);
    scan_rpm(store, &mut findings);
    scan_sshd(&mut findings);

    let sockets = read_listening_sockets();
    scan_external_listeners(&sockets, &mut findings);
    scan_ai_servers(&sockets, &mut findings);
    scan_sensitive_files(root, &mut findings);
    scan_ai_dependencies(root, store, &mut findings);
    scan_ai_configs(root, &mut findings);
    Ok(findings)
}

fn scan_dpkg(store: &AdvisoryStore, findings: &mut Vec<Finding>) {
    let Ok(status) = fs::read_to_string("/var/lib/dpkg/status") else {
        return;
    };
    for package in status.split("\n\n") {
        let fields = package.lines().filter_map(|line| {
            let (key, value) = line.split_once(": ")?;
            Some((key, value))
        }).collect::<HashMap<_, _>>();
        if fields.get("Status") != Some(&"install ok installed") {
            continue;
        }
        let (Some(name), Some(version)) = (fields.get("Package"), fields.get("Version")) else {
            continue;
        };
        append_advisory_findings(name, version, store, findings);
    }
}

fn scan_rpm(store: &AdvisoryStore, findings: &mut Vec<Finding>) {
    for database in ["/var/lib/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite"] {
        let path = Path::new(database);
        if !path.is_file() {
            continue;
        }
        let Ok(connection) = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        ) else {
            continue;
        };
        let tables = if let Ok(mut statement) =
            connection.prepare("SELECT name FROM sqlite_master WHERE type='table'")
        {
            statement
                .query_map([], |row| row.get::<_, String>(0))
                .map(|rows| rows.filter_map(Result::ok).collect::<Vec<_>>())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        for table in tables {
            if !table.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_') {
                continue;
            }
            let columns = if let Ok(mut statement) =
                connection.prepare(&format!("PRAGMA table_info(\"{table}\")"))
            {
                statement
                    .query_map([], |row| row.get::<_, String>(1))
                    .map(|rows| rows.filter_map(Result::ok).collect::<Vec<_>>())
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            if !(columns.iter().any(|column| column == "name")
                && columns.iter().any(|column| column == "version"))
            {
                continue;
            }
            let query = format!("SELECT name, version FROM \"{table}\"");
            let Ok(mut statement) = connection.prepare(&query) else { continue };
            let Ok(rows) = statement.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            }) else { continue };
            for row in rows.flatten() {
                append_advisory_findings(&row.0, &row.1, store, findings);
            }
        }
    }
}

fn append_advisory_findings(
    package: &str,
    version: &str,
    store: &AdvisoryStore,
    findings: &mut Vec<Finding>,
) {
    let Ok(advisories) = store.match_package(package, version) else { return };
    for advisory in advisories {
        let seed_rule = advisory.source == "REVIVOR-SEED";
        let severity = if seed_rule {
            "low"
        } else {
            match advisory.cvss.unwrap_or(5.0) {
                score if score >= 9.0 => "critical",
                score if score >= 7.0 => "high",
                score if score >= 4.0 => "medium",
                _ => "low",
            }
        };
        let cve = advisory.id.starts_with("CVE-").then_some(advisory.id.as_str());
        findings.push(make_finding(
            &advisory.id,
            severity,
            if seed_rule { "AI dependency requires advisory review" } else { "Package matches a local security advisory" },
            &format!("{package} {version}: {}", advisory.summary),
            &format!("The computer has the AI helper package {package} installed. Its current safety should be checked against trusted update notes."),
            "An old or vulnerable software component can give an attacker an easier path into a service.",
            &match advisory.fixed_version {
                Some(fixed) => format!("Plan an upgrade to version {fixed} or later after testing compatibility."),
                None if seed_rule => "Import a fresh, signed OSV advisory bundle and review the package version.".to_string(),
                None => "Check the authoritative advisory for a fixed version before changing this package.".to_string(),
            },
            "dependency",
            None,
            Some(package),
            cve,
            advisory.cvss,
            false,
            None,
            false,
            vec![format!("Installed version: {version}"), format!("Advisory source: {}", advisory.source)],
        ));
    }
}

fn scan_sshd(findings: &mut Vec<Finding>) {
    let path = Path::new("/etc/ssh/sshd_config");
    let Ok(text) = fs::read_to_string(path) else { return };
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let mut words = line.split_whitespace();
        let (Some(directive), Some(value)) = (words.next(), words.next()) else { continue };
        let issue = match directive.to_ascii_lowercase().as_str() {
            "permitrootlogin" if value.eq_ignore_ascii_case("yes") => Some((
                "REV-LNX-SSH-ROOT",
                "SSH permits direct root login",
                "The remote front door allows someone to try signing in as the computer's all-powerful administrator.",
                "Disable direct root SSH login and use named accounts with audited privilege elevation.",
            )),
            "passwordauthentication" if value.eq_ignore_ascii_case("yes") => Some((
                "REV-LNX-SSH-PASSWORD",
                "SSH password authentication is enabled",
                "Remote sign-in accepts reusable passwords instead of requiring a stronger key-based sign-in.",
                "Prefer managed public-key authentication and verify recovery access before disabling passwords.",
            )),
            "permitemptypasswords" if value.eq_ignore_ascii_case("yes") => Some((
                "REV-LNX-SSH-EMPTY",
                "SSH accepts empty passwords",
                "A remote account may be allowed to sign in without a password.",
                "Set PermitEmptyPasswords to no and verify the effective SSH configuration.",
            )),
            _ => None,
        };
        if let Some((id, title, explanation, fix)) = issue {
            findings.push(make_finding(
                id,
                "high",
                title,
                &format!("{} is configured as {}.", directive, value),
                explanation,
                "Weak remote sign-in settings make unauthorized access more likely.",
                fix,
                "access",
                Some(path),
                None,
                None,
                None,
                false,
                None,
                false,
                vec![line.to_string()],
            ));
        }
    }
}

fn read_listening_sockets() -> Vec<Socket> {
    let mut sockets = Vec::new();
    let process_map = socket_process_map();
    for file in ["/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6"] {
        let Ok(contents) = fs::read_to_string(file) else { continue };
        let is_udp = file.contains("/udp");
        for line in contents.lines().skip(1) {
            let columns = line.split_whitespace().collect::<Vec<_>>();
            if columns.len() < 10 || (columns[3] != "0A" && !(is_udp && columns[3] == "07")) {
                continue;
            }
            let Some((address_hex, port_hex)) = columns[1].split_once(':') else { continue };
            let Ok(port) = u16::from_str_radix(port_hex, 16) else { continue };
            let address = if address_hex.chars().all(|character| character == '0') {
                if address_hex.len() == 8 { "0.0.0.0" } else { "::" }.to_string()
            } else {
                address_hex.to_string()
            };
            sockets.push(Socket {
                address,
                port,
                inode: columns[9].to_string(),
                pid: process_map.get(columns[9]).copied(),
            });
        }
    }
    sockets
}

fn socket_process_map() -> HashMap<String, u32> {
    let Ok(processes) = fs::read_dir("/proc") else { return HashMap::new() };
    let mut sockets = HashMap::new();
    for process in processes.flatten() {
        let Some(pid) = process.file_name().to_str().and_then(|name| name.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(descriptors) = fs::read_dir(process.path().join("fd")) else { continue };
        for descriptor in descriptors.flatten() {
            let Ok(target) = fs::read_link(descriptor.path()) else { continue };
            let target = target.to_string_lossy();
            if let Some(inode) = target.strip_prefix("socket:[").and_then(|value| value.strip_suffix(']')) {
                sockets.entry(inode.to_string()).or_insert(pid);
            }
        }
    }
    sockets
}

fn scan_external_listeners(sockets: &[Socket], findings: &mut Vec<Finding>) {
    for socket in sockets.iter().filter(|socket| {
        socket.address == "0.0.0.0" || socket.address == "::"
    }) {
        findings.push(make_finding(
            "REV-LNX-LISTEN-ALL",
            "medium",
            "Service listens on every network interface",
            &format!("A socket is bound to {}:{} (kernel socket {}).", socket.address, socket.port, socket.inode),
            "A service is listening on every network connection the computer can use, not just its private local address.",
            "A service reachable from other networks has a larger audience and should have deliberate access controls.",
            "Confirm this listener is intended, restrict it to trusted interfaces, and verify authentication and firewall rules.",
            "exposure",
            None,
            None,
            None,
            None,
            socket.pid.is_some(),
            socket.pid,
            true,
            vec![format!("{}:{}", socket.address, socket.port)],
        ));
    }
}

fn scan_ai_servers(sockets: &[Socket], findings: &mut Vec<Finding>) {
    const AI_PORTS: [u16; 3] = [11434, 8000, 8080];
    for socket in sockets.iter().filter(|socket| AI_PORTS.contains(&socket.port)) {
        if socket.address != "0.0.0.0" && socket.address != "::" {
            continue;
        }
        let server = match socket.port {
            11434 => "Ollama",
            8000 => "vLLM (possible; confirm process identity)",
            _ => "LocalAI (possible; confirm process identity)",
        };
        findings.push(make_finding(
            "REV-AI-BIND-ALL",
            "high",
            "Local AI service listens on all interfaces",
            &format!("{server} is associated with a listener on {}:{}; authentication was not confirmed by this network-only check.", socket.address, socket.port),
            "An AI helper may be answering requests from outside the computer instead of only from its own room.",
            "Unintended access to an AI service can expose data or allow others to consume its resources.",
            "Confirm the process, enable authentication, and bind it to 127.0.0.1 unless remote access is explicitly required.",
            "exposure",
            None,
            None,
            None,
            None,
            socket.pid.is_some(),
            socket.pid,
            true,
            vec![format!("{}:{}", socket.address, socket.port), "Authentication state was not probed.".into()],
        ));
    }
}

fn scan_sensitive_files(root: &Path, findings: &mut Vec<Finding>) {
    let mut candidates = vec![
        PathBuf::from("/etc/passwd"),
        PathBuf::from("/etc/shadow"),
        PathBuf::from("/etc/sudoers"),
        PathBuf::from("/etc/ssh/sshd_config"),
    ];
    find_sensitive_files(root, 0, &mut candidates);
    find_sensitive_files(Path::new("/etc"), 0, &mut candidates);
    let mut seen = std::collections::HashSet::new();
    for path in candidates {
        if !seen.insert(path.clone()) {
            continue;
        }
        let Ok(metadata) = fs::symlink_metadata(&path) else { continue };
        if !metadata.is_file() {
            continue;
        }
        let mode = metadata.permissions().mode();
        if mode & 0o002 != 0 {
            findings.push(make_finding(
                "REV-LNX-WORLD-WRITABLE",
                "high",
                "Sensitive file can be changed by any local user",
                &format!("{} has world-write permission.", path.display()),
                "A sensitive computer file can be changed by any user, like leaving an important notice where anyone can rewrite it.",
                "An untrusted local account could alter settings, credentials, or security records.",
                "Remove the world-write permission after confirming the service that owns the file.",
                "integrity",
                Some(&path),
                None,
                None,
                None,
                false,
                None,
                false,
                vec![format!("Unix mode: {:o}", mode & 0o7777)],
            ));
        }
        if path.file_name().is_some_and(|name| name == ".env")
            && mode & 0o077 != 0
        {
            let Ok(content) = fs::read_to_string(&path) else { continue };
            let secret_names = content.lines().filter_map(|line| {
                let (name, value) = line.split_once('=')?;
                let name = name.trim();
                let value = value.trim().trim_matches('"').trim_matches('\'');
                let is_key = name == "OPENAI_API_KEY" || name == "ANTHROPIC_API_KEY";
                (is_key && !value.is_empty()).then_some(name.to_string())
            }).collect::<Vec<_>>();
            if !secret_names.is_empty() {
                findings.push(make_finding(
                    "REV-AI-PLAINTEXT-KEY",
                    "high",
                    "AI service key is in a broadly readable environment file",
                    &format!("{} contains configured AI service key names and has mode {:o}. Secret values were not copied into the report.", path.display(), mode & 0o7777),
                    "A private service key is written in a file that other local users may be able to read.",
                    "Someone who copies this key could use the service account or run up charges.",
                    "Review the key with its owner, rotate it if exposure is suspected, then restrict the file to its owner (0600).",
                    "secrets",
                    Some(&path),
                    None,
                    None,
                    None,
                    false,
                    None,
                    false,
                    secret_names,
                ));
            }
        }
    }
}

fn find_sensitive_files(path: &Path, depth: usize, output: &mut Vec<PathBuf>) {
    if depth > 5 {
        return;
    }
    let Ok(entries) = fs::read_dir(path) else { return };
    for entry in entries.flatten() {
        let file_path = entry.path();
        let Ok(file_type) = entry.file_type() else { continue };
        if file_type.is_file() {
            let name = entry.file_name();
            if name == ".env" || name == "id_rsa" || name == "id_ed25519" {
                output.push(file_path);
            }
        } else if file_type.is_dir() {
            let name = entry.file_name();
            if name == ".git" || name == "target" || name == "node_modules" {
                continue;
            }
            find_sensitive_files(&file_path, depth + 1, output);
        }
    }
}

fn scan_ai_dependencies(root: &Path, store: &AdvisoryStore, findings: &mut Vec<Finding>) {
    let mut files = Vec::new();
    find_dependency_files(root, 0, &mut files);
    for path in files {
        let Ok(content) = fs::read_to_string(&path) else { continue };
        let parsed = if path.file_name().is_some_and(|name| name == "requirements.txt") {
            parse_requirements(&content)
        } else if path.file_name().is_some_and(|name| name == "package-lock.json") {
            parse_package_lock(&content)
        } else if path.file_name().is_some_and(|name| name == "uv.lock") {
            parse_uv_lock(&content)
        } else {
            Vec::new()
        };
        for (name, version) in parsed {
            append_advisory_findings_with_path(&name, &version, &path, store, findings);
        }
    }
}

fn append_advisory_findings_with_path(
    package: &str,
    version: &str,
    path: &Path,
    store: &AdvisoryStore,
    findings: &mut Vec<Finding>,
) {
    let start = findings.len();
    append_advisory_findings(package, version, store, findings);
    for finding in &mut findings[start..] {
        finding.file_path = Some(path.display().to_string());
        finding.evidence.push(format!("Dependency manifest: {}", path.display()));
    }
}

fn find_dependency_files(root: &Path, depth: usize, output: &mut Vec<PathBuf>) {
    if depth > 7 {
        return;
    }
    let Ok(entries) = fs::read_dir(root) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else { continue };
        if file_type.is_file()
            && ["requirements.txt", "uv.lock", "package-lock.json"]
                .iter()
                .any(|name| path.file_name().is_some_and(|file| file == *name))
        {
            output.push(path);
        } else if file_type.is_dir() {
            let name = entry.file_name();
            if [".git", ".venv", "__pycache__", "node_modules", "target"]
                .iter()
                .any(|excluded| name == *excluded)
            {
                continue;
            }
            find_dependency_files(&path, depth + 1, output);
        }
    }
}

fn parse_requirements(content: &str) -> Vec<(String, String)> {
    content.lines().filter_map(|line| {
        let line = line.split('#').next()?.trim();
        if line.is_empty() || line.starts_with('-') {
            return None;
        }
        let (name, version) = line.split_once("==")?;
        Some((normalize_pkg(name), version.trim().to_string()))
    }).collect()
}

fn parse_package_lock(content: &str) -> Vec<(String, String)> {
    let Ok(root) = serde_json::from_str::<Value>(content) else { return Vec::new() };
    let Some(packages) = root.get("packages").and_then(Value::as_object) else { return Vec::new() };
    packages.iter().filter_map(|(path, package)| {
        if path.is_empty() {
            return None;
        }
        let name = package.get("name").and_then(Value::as_str)
            .or_else(|| path.rsplit("node_modules/").next())?;
        let version = package.get("version").and_then(Value::as_str)?;
        Some((normalize_pkg(name), version.to_string()))
    }).collect()
}

fn parse_uv_lock(content: &str) -> Vec<(String, String)> {
    let Ok(lock) = content.parse::<toml::Value>() else { return Vec::new() };
    lock.get("package").and_then(toml::Value::as_array).into_iter().flatten().filter_map(|package| {
        Some((
            normalize_pkg(package.get("name")?.as_str()?),
            package.get("version")?.as_str()?.to_string(),
        ))
    }).collect()
}

fn normalize_pkg(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "-").replace('.', "-")
}

fn scan_ai_configs(root: &Path, findings: &mut Vec<Finding>) {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let mut paths = vec![root.join("mcp.json")];
    if let Some(home) = home {
        paths.extend([
            home.join(".config/Claude/claude_desktop_config.json"),
            home.join("Library/Application Support/Claude/claude_desktop_config.json"),
        ]);
    }
    for path in paths {
        let Ok(content) = fs::read_to_string(&path) else { continue };
        let Ok(config) = serde_json::from_str::<Value>(&content) else { continue };
        let mut tool_names = Vec::new();
        inspect_mcp_tools(&config, &mut tool_names);
        if tool_names.is_empty() {
            continue;
        }
        findings.push(make_finding(
            "REV-AI-MCP-UNRESTRICTED",
            "high",
            "AI tool configuration can run broad system commands",
            &format!("{} contains potentially unrestricted shell or root-filesystem tool settings.", path.display()),
            "An AI helper may have been given a master key that lets it run computer commands or browse nearly every file.",
            "A mistaken or manipulated AI request could trigger commands or reveal files beyond the intended task.",
            "Review each tool's allowed commands and directories; remove unrestricted shell access and limit file access to a dedicated workspace.",
            "access",
            Some(&path),
            None,
            None,
            None,
            false,
            None,
            false,
            tool_names,
        ));
    }
}

fn inspect_mcp_tools(value: &Value, findings: &mut Vec<String>) {
    match value {
        Value::Object(object) => {
            for (key, child) in object {
                let lowered = key.to_ascii_lowercase();
                if (lowered.contains("shell") || lowered.contains("command"))
                    && child.as_bool() == Some(true)
                {
                    findings.push(format!("{key}: enabled"));
                }
                if (lowered.contains("filesystem") || lowered.contains("allowed"))
                    && child.as_array().is_some_and(|items| {
                        items.iter().any(|item| item.as_str().is_some_and(|path| path == "/" || path == "*"))
                    })
                {
                    findings.push(format!("{key}: root or wildcard path"));
                }
                inspect_mcp_tools(child, findings);
            }
        }
        Value::Array(values) => values.iter().for_each(|value| inspect_mcp_tools(value, findings)),
        _ => {}
    }
}
