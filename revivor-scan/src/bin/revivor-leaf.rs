use std::{env, fs, path::PathBuf, process::ExitCode};

use reqwest::{Certificate, Identity};
use revivor_scan::{scan_local, signed_inventory};

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Revivor Leaf upload failed: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let root = env::args().nth(1).map(PathBuf::from).unwrap_or_else(|| ".".into());
    let endpoint = env::var("REVIVOR_AGENT_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:8181/api/revivor/leaf/ingest".into());
    let token = env::var("REVIVOR_LEAF_TOKEN").or_else(|_| {
        fs::read_to_string(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../certs/revivor_leaf_token"),
        )
        .map(|token| token.trim().to_string())
    }).map_err(|_| "REVIVOR_LEAF_TOKEN must be configured for authenticated inventory upload")?;
    let parsed = reqwest::Url::parse(&endpoint)?;
    let is_loopback_http = parsed.scheme() == "http"
        && parsed.host_str().is_some_and(|host| host == "127.0.0.1" || host == "localhost" || host == "::1");
    if parsed.scheme() != "https" && !is_loopback_http {
        return Err("remote leaf uploads require HTTPS with mutual TLS; plain HTTP is allowed only to loopback".into());
    }

    eprintln!("Revivor Leaf: scanning this host...");
    let scan = scan_local(&root)?;
    let inventory = signed_inventory(&scan)?;
    let mut client = reqwest::Client::builder().timeout(std::time::Duration::from_secs(30));
    if parsed.scheme() == "https" {
        let client_cert = env::var("REVIVOR_LEAF_CLIENT_CERT")?;
        let client_key = env::var("REVIVOR_LEAF_CLIENT_KEY")?;
        let ca_file = env::var("REVIVOR_LEAF_CA_CERT")?;
        let mut identity_bytes = fs::read(client_cert)?;
        identity_bytes.extend_from_slice(&fs::read(client_key)?);
        client = client
            .identity(Identity::from_pem(&identity_bytes)?)
            .add_root_certificate(Certificate::from_pem(&fs::read(ca_file)?)?);
    }
    let response = client
        .build()?
        .post(endpoint)
        .bearer_auth(token)
        .json(&inventory)
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!(
            "agent rejected signed inventory with HTTP {}: {}",
            response.status(),
            response.text().await.unwrap_or_default()
        ).into());
    }
    println!("Revivor Leaf inventory accepted by the configured Revivor agent.");
    Ok(())
}
