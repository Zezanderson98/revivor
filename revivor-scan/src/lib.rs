use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "windows")]
mod windows;

pub const SCHEMA_VERSION: &str = "1.0";

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("SQLite advisory store error: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("signing key error: {0}")]
    Crypto(String),
    #[error("remote inventory upload failed: {0}")]
    Upload(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule_id: String,
    pub severity: String,
    pub title: String,
    pub summary: String,
    pub plain_english: String,
    pub why_it_matters: String,
    pub recommended_action: String,
    pub category: String,
    pub file_path: Option<String>,
    pub package: Option<String>,
    pub cve: Option<String>,
    pub cvss: Option<f32>,
    pub revivor_risk_score: f32,
    pub loaded_in_memory: bool,
    pub active_pid: Option<u32>,
    pub exposed_externally: bool,
    pub evidence: Vec<String>,
    pub controls: BTreeMap<String, Vec<String>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanResult {
    pub schema_version: String,
    pub report_id: String,
    pub generated_utc: String,
    pub host: String,
    pub grade: String,
    pub findings: Vec<Finding>,
    pub warnings: Vec<String>,
    pub canonical_sha256: Option<String>,
    pub signature: Option<String>,
    pub signer_public_key: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedInventory {
    pub schema_version: String,
    pub host: String,
    pub generated_utc: String,
    pub findings: Vec<Finding>,
    pub public_key: String,
    pub payload_sha256: String,
    pub signature: String,
}

#[derive(Serialize)]
struct CanonicalScan<'a> {
    schema_version: &'a str,
    report_id: &'a str,
    generated_utc: &'a str,
    host: &'a str,
    grade: &'a str,
    findings: &'a [Finding],
    warnings: &'a [String],
}

#[derive(Serialize)]
struct CanonicalInventory<'a> {
    schema_version: &'a str,
    host: &'a str,
    generated_utc: &'a str,
    findings: &'a [Finding],
}

#[derive(Clone, Debug)]
pub struct PackageAdvisory {
    pub id: String,
    pub summary: String,
    pub fixed_version: Option<String>,
    pub cvss: Option<f32>,
    pub source: String,
}

pub struct AdvisoryStore {
    connection: Connection,
}

impl AdvisoryStore {
    pub fn open(path: &Path) -> Result<Self, ScanError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        Self::initialize(Connection::open(path)?)
    }

    pub fn in_memory() -> Result<Self, ScanError> {
        Self::initialize(Connection::open_in_memory()?)
    }

    fn initialize(connection: Connection) -> Result<Self, ScanError> {
        connection.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS advisories (
                 id TEXT NOT NULL,
                 package TEXT NOT NULL,
                 summary TEXT NOT NULL,
                 fixed_version TEXT,
                 cvss REAL,
                 source TEXT NOT NULL,
                 PRIMARY KEY (id, package)
             );
             CREATE INDEX IF NOT EXISTS advisories_package ON advisories(package);",
        )?;
        let store = Self { connection };
        store.seed_local_rules()?;
        Ok(store)
    }

    fn seed_local_rules(&self) -> Result<(), ScanError> {
        // These are review rules, not claims that a package version has a known CVE.
        for package in ["langchain", "llama-index", "transformers", "gradio"] {
            self.connection.execute(
                "INSERT OR IGNORE INTO advisories
                 (id, package, summary, fixed_version, cvss, source)
                 VALUES (?1, ?2, ?3, NULL, NULL, 'REVIVOR-SEED')",
                params![
                    format!("REV-AI-REVIEW-{package}"),
                    normalize_package(package),
                    "AI-related dependency detected; validate against a current signed OSV advisory feed"
                ],
            )?;
        }
        Ok(())
    }

    pub fn ingest_osv_json(&mut self, input: &[u8]) -> Result<usize, ScanError> {
        let root: serde_json::Value = serde_json::from_slice(input)?;
        let advisories = root
            .get("vulnerabilities")
            .or_else(|| root.get("vulns"))
            .and_then(serde_json::Value::as_array)
            .cloned()
            .map(serde_json::Value::Array)
            .unwrap_or_else(|| serde_json::Value::Array(vec![root]));
        let entries = advisories.as_array().expect("array constructed above");
        let transaction = self.connection.transaction()?;
        let mut inserted = 0;
        for advisory in entries {
            let id = advisory
                .get("id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("OSV-UNKNOWN");
            let summary = advisory
                .get("summary")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("OSV advisory");
            let cvss = advisory
                .pointer("/severity/0/score")
                .and_then(serde_json::Value::as_str)
                .and_then(|value| value.parse::<f32>().ok())
                .filter(|value| (0.0..=10.0).contains(value));
            let affected = advisory
                .get("affected")
                .and_then(serde_json::Value::as_array)
                .cloned()
                .unwrap_or_default();
            for package in affected {
                let name = package
                    .pointer("/package/name")
                    .and_then(serde_json::Value::as_str);
                let Some(name) = name else { continue };
                let fixed = package
                    .get("ranges")
                    .and_then(serde_json::Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|range| range.get("events").and_then(serde_json::Value::as_array))
                    .flatten()
                    .find_map(|event| event.get("fixed").and_then(serde_json::Value::as_str));
                transaction.execute(
                    "INSERT OR REPLACE INTO advisories
                     (id, package, summary, fixed_version, cvss, source)
                     VALUES (?1, ?2, ?3, ?4, ?5, 'OSV')",
                    params![id, normalize_package(name), summary, fixed, cvss],
                )?;
                inserted += 1;
            }
        }
        transaction.commit()?;
        Ok(inserted)
    }

    pub fn ingest_cisa_kev_json(&mut self, input: &[u8]) -> Result<usize, ScanError> {
        let root: serde_json::Value = serde_json::from_slice(input)?;
        let entries = root
            .get("vulnerabilities")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        let transaction = self.connection.transaction()?;
        for entry in &entries {
            let cve = entry
                .get("cveID")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("CVE-UNKNOWN");
            let vendor = entry
                .get("vendorProject")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let product = entry
                .get("product")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let description = entry
                .get("shortDescription")
                .and_then(serde_json::Value::as_str)
                .or_else(|| entry.get("vulnerabilityName").and_then(serde_json::Value::as_str))
                .unwrap_or("Listed in CISA Known Exploited Vulnerabilities catalog");
            transaction.execute(
                "INSERT OR REPLACE INTO advisories
                 (id, package, summary, fixed_version, cvss, source)
                 VALUES (?1, ?2, ?3, NULL, NULL, 'CISA-KEV')",
                params![cve, normalize_package(&format!("{vendor}{product}")), description],
            )?;
        }
        let count = entries.len();
        transaction.commit()?;
        Ok(count)
    }

    pub fn match_package(
        &self,
        name: &str,
        version: &str,
    ) -> Result<Vec<PackageAdvisory>, ScanError> {
        let mut statement = self.connection.prepare(
            "SELECT id, summary, fixed_version, cvss, source
             FROM advisories WHERE package = ?1 ORDER BY id",
        )?;
        let rows = statement.query_map([normalize_package(name)], |row| {
            Ok(PackageAdvisory {
                id: row.get(0)?,
                summary: row.get(1)?,
                fixed_version: row.get(2)?,
                cvss: row.get(3)?,
                source: row.get(4)?,
            })
        })?;
        let mut matches = Vec::new();
        for row in rows {
            let advisory = row?;
            if advisory
                .fixed_version
                .as_deref()
                .map_or(true, |fixed| compare_versions(version, fixed).is_lt())
            {
                matches.push(advisory);
            }
        }
        Ok(matches)
    }
}

pub trait Collector: Send + Sync {
    fn collect(&self, root: &Path, store: &AdvisoryStore) -> Result<Vec<Finding>, ScanError>;
}

#[cfg(target_os = "linux")]
struct PlatformCollector;
#[cfg(target_os = "windows")]
struct PlatformCollector;
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
struct PlatformCollector;

impl Collector for PlatformCollector {
    fn collect(&self, root: &Path, store: &AdvisoryStore) -> Result<Vec<Finding>, ScanError> {
        #[cfg(target_os = "linux")]
        {
            linux::collect(root, store)
        }
        #[cfg(target_os = "windows")]
        {
            windows::collect(root, store)
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            let _ = (root, store);
            Ok(Vec::new())
        }
    }
}

pub fn scan_local(root: &Path) -> Result<ScanResult, ScanError> {
    let path = std::env::var_os("REVIVOR_ADVISORY_DB")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir)
                .join(".local/share/revivor/advisories.sqlite3")
        });
    let store = AdvisoryStore::open(&path)?;
    scan_with_collector(root, &PlatformCollector, &store)
}

pub fn scan_with_collector(
    root: &Path,
    collector: &dyn Collector,
    store: &AdvisoryStore,
) -> Result<ScanResult, ScanError> {
    let mut findings = collector.collect(root, store)?;
    findings.sort_by(|left, right| {
        severity_order(&right.severity)
            .cmp(&severity_order(&left.severity))
            .then_with(|| left.title.cmp(&right.title))
    });
    for (index, finding) in findings.iter_mut().enumerate() {
        finding.id = format!("RV-{}-{:04}", host_id(), index + 1);
    }
    let now = Utc::now();
    let mut result = ScanResult {
        schema_version: SCHEMA_VERSION.into(),
        report_id: format!("RV-{}-{}", host_id(), now.timestamp_millis()),
        generated_utc: now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        host: host_name(),
        grade: fleet_grade(&findings),
        findings,
        warnings: Vec::new(),
        canonical_sha256: None,
        signature: None,
        signer_public_key: None,
    };
    sign_scan_result(&mut result)?;
    Ok(result)
}

pub fn sign_scan_result(result: &mut ScanResult) -> Result<(), ScanError> {
    let key = load_or_create_signing_key(&signing_key_dir())?;
    let payload = canonical_scan(result)?;
    result.canonical_sha256 = Some(hex::encode(Sha256::digest(&payload)));
    result.signature = Some(hex::encode(key.sign(&payload).to_bytes()));
    result.signer_public_key = Some(hex::encode(key.verifying_key().to_bytes()));
    Ok(())
}

pub fn signed_inventory(result: &ScanResult) -> Result<SignedInventory, ScanError> {
    let key = load_or_create_signing_key(&signing_key_dir())?;
    let payload = serde_json::to_vec(&CanonicalInventory {
        schema_version: &result.schema_version,
        host: &result.host,
        generated_utc: &result.generated_utc,
        findings: &result.findings,
    })?;
    Ok(SignedInventory {
        schema_version: result.schema_version.clone(),
        host: result.host.clone(),
        generated_utc: result.generated_utc.clone(),
        findings: result.findings.clone(),
        public_key: hex::encode(key.verifying_key().to_bytes()),
        payload_sha256: hex::encode(Sha256::digest(&payload)),
        signature: hex::encode(key.sign(&payload).to_bytes()),
    })
}

pub fn verify_inventory(inventory: &SignedInventory) -> bool {
    let Ok(key_bytes) = hex::decode(&inventory.public_key) else {
        return false;
    };
    let Ok(key_bytes): Result<[u8; 32], _> = key_bytes.try_into() else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&key_bytes) else {
        return false;
    };
    let Ok(signature_bytes) = hex::decode(&inventory.signature) else {
        return false;
    };
    let Ok(signature_bytes): Result<[u8; 64], _> = signature_bytes.try_into() else {
        return false;
    };
    let Ok(payload) = serde_json::to_vec(&CanonicalInventory {
        schema_version: &inventory.schema_version,
        host: &inventory.host,
        generated_utc: &inventory.generated_utc,
        findings: &inventory.findings,
    }) else {
        return false;
    };
    if hex::encode(Sha256::digest(&payload)) != inventory.payload_sha256 {
        return false;
    }
    key.verify(&payload, &Signature::from_bytes(&signature_bytes))
        .is_ok()
}

pub fn verify_canonical_signature(payload: &[u8], sha256: &str, key_hex: &str, signature_hex: &str) -> bool {
    if hex::encode(Sha256::digest(payload)) != sha256 {
        return false;
    }
    let Ok(key_bytes) = hex::decode(key_hex) else { return false };
    let Ok(key_bytes): Result<[u8; 32], _> = key_bytes.try_into() else { return false };
    let Ok(key) = VerifyingKey::from_bytes(&key_bytes) else { return false };
    let Ok(signature_bytes) = hex::decode(signature_hex) else { return false };
    let Ok(signature_bytes): Result<[u8; 64], _> = signature_bytes.try_into() else { return false };
    key.verify(payload, &Signature::from_bytes(&signature_bytes)).is_ok()
}

pub fn risk_score(cvss: Option<f32>, loaded_in_memory: bool, exposed_externally: bool) -> f32 {
    let base = cvss.unwrap_or(3.0).clamp(0.0, 10.0);
    (base
        + if loaded_in_memory { 0.8 } else { 0.0 }
        + if exposed_externally { 1.2 } else { 0.0 })
    .clamp(0.0, 10.0)
}

pub fn fleet_grade(findings: &[Finding]) -> String {
    let total = findings.iter().map(|finding| finding.revivor_risk_score).sum::<f32>();
    let average = if findings.is_empty() {
        0.0
    } else {
        total / findings.len() as f32
    };
    if findings.iter().any(|finding| finding.severity == "critical") || average >= 8.0 {
        "F"
    } else if average >= 6.0 {
        "D"
    } else if average >= 4.0 {
        "C"
    } else if average >= 2.0 {
        "B"
    } else {
        "A"
    }
    .to_string()
}

pub fn compliance_controls(category: &str) -> BTreeMap<String, Vec<String>> {
    let values = match category {
        "transport" | "exposure" => [
            ("NDPA 2023", "s.39"),
            ("HIPAA", "164.312(e)(1)"),
            ("SOC 2 TSC", "CC6.1"),
            ("ISO/IEC 27001:2022", "A.8.20"),
            ("CIS Benchmarks", "4.1"),
            ("NIST AI RMF", "GOVERN-1.1"),
            ("OWASP Top 10 for LLM", "LLM06"),
        ],
        "dependency" => [
            ("NDPA 2023", "s.39"),
            ("HIPAA", "164.308(a)(1)(ii)(A)"),
            ("SOC 2 TSC", "CC7.1"),
            ("ISO/IEC 27001:2022", "A.8.8"),
            ("CIS Benchmarks", "7.4"),
            ("NIST AI RMF", "MAP-5.1"),
            ("OWASP Top 10 for LLM", "LLM03"),
        ],
        "integrity" | "secrets" | "access" => [
            ("NDPA 2023", "s.39"),
            ("HIPAA", "164.312(c)(1)"),
            ("SOC 2 TSC", "CC6.1"),
            ("ISO/IEC 27001:2022", "A.8.9"),
            ("CIS Benchmarks", "5.2"),
            ("NIST AI RMF", "MAP-1.5"),
            ("OWASP Top 10 for LLM", "LLM02"),
        ],
        _ => [
            ("NDPA 2023", "s.39"),
            ("HIPAA", "164.308(a)(6)(ii)"),
            ("SOC 2 TSC", "CC7.2"),
            ("ISO/IEC 27001:2022", "A.8.16"),
            ("CIS Benchmarks", "8.1"),
            ("NIST AI RMF", "MEASURE-2.1"),
            ("OWASP Top 10 for LLM", "LLM01"),
        ],
    };
    values
        .into_iter()
        .map(|(standard, control)| (standard.to_string(), vec![control.to_string()]))
        .collect()
}

pub fn make_finding(
    rule_id: &str,
    severity: &str,
    title: &str,
    summary: &str,
    plain_english: &str,
    why_it_matters: &str,
    recommended_action: &str,
    category: &str,
    file_path: Option<&Path>,
    package: Option<&str>,
    cve: Option<&str>,
    cvss: Option<f32>,
    loaded_in_memory: bool,
    active_pid: Option<u32>,
    exposed_externally: bool,
    evidence: Vec<String>,
) -> Finding {
    Finding {
        id: String::new(),
        rule_id: rule_id.into(),
        severity: severity.into(),
        title: title.into(),
        summary: summary.into(),
        plain_english: plain_english.into(),
        why_it_matters: why_it_matters.into(),
        recommended_action: recommended_action.into(),
        category: category.into(),
        file_path: file_path.map(|path| path.display().to_string()),
        package: package.map(str::to_string),
        cve: cve.map(str::to_string),
        cvss,
        revivor_risk_score: risk_score(cvss, loaded_in_memory, exposed_externally),
        loaded_in_memory,
        active_pid,
        exposed_externally,
        evidence,
        controls: compliance_controls(category),
    }
}

pub fn report_markdown(result: &ScanResult) -> String {
    let mut report = format!(
        "# Revivor Security & Compliance Report\n\n- Report ID: `{}`\n- Generated UTC: `{}`\n- Host: `{}`\n- Fleet grade: **{}**\n- Findings: **{}**\n\n",
        result.report_id, result.generated_utc, result.host, result.grade, result.findings.len()
    );
    report.push_str("| Severity | Finding | Risk | CVE | Runtime | Exposure | Controls |\n|---|---|---:|---|---|---|---|\n");
    for finding in &result.findings {
        let controls = finding
            .controls
            .iter()
            .map(|(standard, controls)| format!("{standard}: {}", controls.join(", ")))
            .collect::<Vec<_>>()
            .join("<br>");
        report.push_str(&format!(
            "| {} | {} | {:.1}/10 | {} | loaded: {}, PID: {} | {} | {} |\n",
            finding.severity.to_uppercase(),
            md_escape(&finding.title),
            finding.revivor_risk_score,
            finding.cve.as_deref().unwrap_or("—"),
            finding.loaded_in_memory,
            finding.active_pid.map_or("—".into(), |pid| pid.to_string()),
            finding.exposed_externally,
            md_escape(&controls)
        ));
        report.push_str(&format!(
            "\n**Evidence:** {}\n\n**Recommendation:** {}\n\n",
            md_escape(&finding.summary),
            md_escape(&finding.recommended_action)
        ));
    }
    report.push_str(&format!(
        "\n## Verification\n\n- Canonical payload SHA-256: `{}`\n- Ed25519 public key (hex): `{}`\n- Ed25519 signature (hex): `{}`\n\nControl mappings are evidence references, not a certification or legal opinion.\n",
        result.canonical_sha256.as_deref().unwrap_or("unavailable"),
        result.signer_public_key.as_deref().unwrap_or("unavailable"),
        result.signature.as_deref().unwrap_or("unavailable")
    ));
    report
}

pub fn plain_english_json(result: &ScanResult) -> Result<String, ScanError> {
    let cards = result.findings.iter().map(|finding| {
        serde_json::json!({
            "title": finding.title,
            "what_we_found": finding.plain_english,
            "why_it_matters": finding.why_it_matters,
            "what_button_to_click": if finding.category == "secrets" { "Auto-Fix Safely" } else { "Ask your security engineer to review this finding" }
        })
    }).collect::<Vec<_>>();
    Ok(serde_json::to_string_pretty(&serde_json::json!({
        "report_id": result.report_id,
        "generated_utc": result.generated_utc,
        "fleet_grade": result.grade,
        "findings": cards,
        "canonical_sha256": result.canonical_sha256,
        "signature": result.signature
    }))?)
}

pub fn plain_english_html(result: &ScanResult) -> String {
    let cards = result.findings.iter().map(|finding| format!(
        "<article><h2>{}</h2><p><strong>What We Found:</strong> {}</p><p><strong>Why It Matters:</strong> {}</p><p><strong>What Button to Click:</strong> {}</p></article>",
        html_escape(&finding.title),
        html_escape(&finding.plain_english),
        html_escape(&finding.why_it_matters),
        if finding.category == "secrets" { "Auto-Fix Safely (review the backup first)" } else { "Ask your security engineer to review this finding" }
    )).collect::<String>();
    format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Revivor Plain-English Guide</title><style>body{{font:18px system-ui;max-width:900px;margin:2rem auto;padding:0 1rem;color:#111827}}article{{border:1px solid #d1d5db;border-radius:12px;padding:1rem;margin:1rem 0}}.grade{{font-size:2rem;font-weight:800}}@media print{{button{{display:none}}}}</style><h1>Revivor Security Guide</h1><p>Report {} · {}</p><p class=\"grade\">Safety grade: {}</p>{}<p>Locally generated scan evidence. This does not certify legal compliance.</p><button onclick=\"window.print()\">Print / Save as PDF</button></html>",
        html_escape(&result.report_id), html_escape(&result.generated_utc), result.grade, cards
    )
}

pub fn report_pdf(result: &ScanResult) -> Vec<u8> {
    minimal_pdf(&report_markdown(result))
}

fn minimal_pdf(text: &str) -> Vec<u8> {
    let lines = text.lines().flat_map(wrap_line).collect::<Vec<_>>();
    let page_chunks = lines.chunks(48).collect::<Vec<_>>();
    let page_chunks = if page_chunks.is_empty() { vec![&[][..]] } else { page_chunks };
    let font_id = 3 + page_chunks.len() * 2;
    let mut objects = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        format!("<< /Type /Pages /Kids [{}] /Count {} >>",
            (0..page_chunks.len()).map(|i| format!("{} 0 R", 3 + i * 2)).collect::<Vec<_>>().join(" "),
            page_chunks.len()),
    ];
    for (index, lines) in page_chunks.iter().enumerate() {
        let page_id = 3 + index * 2;
        let content_id = page_id + 1;
        objects.push(format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {font_id} 0 R >> >> /Contents {content_id} 0 R >>"));
        let mut content = String::from("BT /F1 9 Tf 48 750 Td 12 TL\n");
        for line in *lines {
            content.push_str(&format!("({}) Tj T*\n", pdf_escape(line)));
        }
        content.push_str("ET");
        objects.push(format!("<< /Length {} >>\nstream\n{}\nendstream", content.len(), content));
    }
    objects.push("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_string());
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut offsets = vec![0usize];
    for (index, object) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{} 0 obj\n{}\nendobj\n", index + 1, object).as_bytes());
    }
    let xref_offset = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", offsets.len()).as_bytes());
    for offset in offsets.iter().skip(1) {
        pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(format!(
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
        offsets.len()
    ).as_bytes());
    pdf
}

fn canonical_scan(result: &ScanResult) -> Result<Vec<u8>, ScanError> {
    Ok(serde_json::to_vec(&CanonicalScan {
        schema_version: &result.schema_version,
        report_id: &result.report_id,
        generated_utc: &result.generated_utc,
        host: &result.host,
        grade: &result.grade,
        findings: &result.findings,
        warnings: &result.warnings,
    })?)
}

fn load_or_create_signing_key(directory: &Path) -> Result<SigningKey, ScanError> {
    fs::create_dir_all(directory)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
    }
    let private_path = directory.join("revivor-ed25519.key");
    let public_path = directory.join("revivor-ed25519.pub");
    if private_path.exists() {
        let private = hex::decode(fs::read_to_string(&private_path)?.trim())
            .map_err(|error| ScanError::Crypto(error.to_string()))?;
        let seed: [u8; 32] = private
            .try_into()
            .map_err(|_| ScanError::Crypto("private key must contain 32 bytes".into()))?;
        let key = SigningKey::from_bytes(&seed);
        if public_path.exists()
            && fs::read_to_string(public_path)?.trim()
                != hex::encode(key.verifying_key().to_bytes())
        {
            return Err(ScanError::Crypto("signing keypair does not match".into()));
        }
        return Ok(key);
    }
    let key = SigningKey::generate(&mut OsRng);
    write_key_file(&private_path, &hex::encode(key.to_bytes()))?;
    write_key_file(&public_path, &hex::encode(key.verifying_key().to_bytes()))?;
    Ok(key)
}

#[cfg(unix)]
fn write_key_file(path: &Path, contents: &str) -> Result<(), ScanError> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    writeln!(file, "{contents}")?;
    Ok(())
}

#[cfg(not(unix))]
fn write_key_file(path: &Path, contents: &str) -> Result<(), ScanError> {
    use std::io::Write;
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    writeln!(file, "{contents}")?;
    Ok(())
}

fn signing_key_dir() -> PathBuf {
    std::env::var_os("REVIVOR_SIGNING_KEY_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../rust-agent/keys"))
}

fn normalize_package(name: &str) -> String {
    name.to_ascii_lowercase()
        .chars()
        .filter(|character| character.is_ascii_alphanumeric() || *character == '-')
        .collect()
}

fn compare_versions(left: &str, right: &str) -> std::cmp::Ordering {
    let parts = |version: &str| {
        version
            .split(|character: char| !character.is_ascii_alphanumeric())
            .filter(|part| !part.is_empty())
            .map(|part| part.parse::<u64>().map_or_else(|_| part.to_ascii_lowercase(), |n| n.to_string()))
            .collect::<Vec<_>>()
    };
    let left = parts(left);
    let right = parts(right);
    for index in 0..left.len().max(right.len()) {
        let a = left.get(index).map(String::as_str).unwrap_or("0");
        let b = right.get(index).map(String::as_str).unwrap_or("0");
        let ordering = match (a.parse::<u64>(), b.parse::<u64>()) {
            (Ok(a), Ok(b)) => a.cmp(&b),
            _ => a.cmp(b),
        };
        if !ordering.is_eq() {
            return ordering;
        }
    }
    std::cmp::Ordering::Equal
}

fn severity_order(severity: &str) -> u8 {
    match severity {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn host_name() -> String {
    #[cfg(target_os = "linux")]
    if let Ok(name) = fs::read_to_string("/etc/hostname") {
        return name.trim().to_string();
    }
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown-host".into())
}

fn host_id() -> String {
    hex::encode(&Sha256::digest(host_name().as_bytes())[..4])
}

fn md_escape(value: &str) -> String {
    value.replace('|', "\\|").replace('\n', " ")
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn pdf_escape(value: &str) -> String {
    value.chars().map(|character| match character {
        '(' => "\\(".to_string(),
        ')' => "\\)".to_string(),
        '\\' => "\\\\".to_string(),
        c if c.is_ascii() => c.to_string(),
        _ => "?".to_string(),
    }).collect()
}

fn wrap_line(line: &str) -> Vec<String> {
    if line.is_empty() { return vec![String::new()] }
    line.chars().collect::<Vec<_>>().chunks(95).map(|part| part.iter().collect()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_rules_work_offline_and_are_not_presented_as_cves() {
        let store = AdvisoryStore::in_memory().unwrap();
        let findings = store.match_package("langchain", "0.1.0").unwrap();
        assert_eq!(findings.len(), 1);
        assert!(findings[0].id.starts_with("REV-AI-REVIEW"));
        assert_eq!(findings[0].cvss, None);
    }

    #[test]
    fn imports_osv_advisories_and_respects_fixed_version() {
        let mut store = AdvisoryStore::in_memory().unwrap();
        store.ingest_osv_json(
            br#"{"vulns":[{"id":"GHSA-test","summary":"test issue","affected":[{"package":{"name":"example-pkg"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}],"severity":[{"score":"8.1"}]}]}"#,
        ).unwrap();
        assert_eq!(store.match_package("example-pkg", "1.9.0").unwrap().len(), 1);
        assert!(store.match_package("example-pkg", "2.0.0").unwrap().is_empty());
    }

    #[test]
    fn imports_cisa_kev_catalog_entries() {
        let mut store = AdvisoryStore::in_memory().unwrap();
        assert_eq!(
            store.ingest_cisa_kev_json(
                br#"{"vulnerabilities":[{"cveID":"CVE-2025-0001","vendorProject":"Acme","product":"Example","vulnerabilityName":"Example issue","shortDescription":"Issue"}]}"#,
            ).unwrap(),
            1
        );
    }

    #[test]
    fn risk_adjusts_for_in_memory_and_external_exposure() {
        assert!(risk_score(Some(7.5), true, true) > risk_score(Some(7.5), false, false));
        assert_eq!(risk_score(Some(10.0), true, true), 10.0);
    }

    #[test]
    fn renders_a_valid_pdf_header() {
        let pdf = minimal_pdf("# Revivor report\nA finding");
        assert!(pdf.starts_with(b"%PDF-1.4"));
        assert!(pdf.ends_with(b"%%EOF\n"));
    }
}
