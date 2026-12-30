use std::{env, fs, path::PathBuf, process::ExitCode};

use revivor_scan::{plain_english_html, plain_english_json, report_markdown, report_pdf, scan_local};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Revivor Scan failed: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut project_dir = PathBuf::from(".");
    let mut output = None;
    let mut format = "json".to_string();
    let mut args = env::args().skip(1);
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--project-dir" => project_dir = args.next().ok_or("--project-dir needs a path")?.into(),
            "--output" => output = Some(PathBuf::from(args.next().ok_or("--output needs a path")?)),
            "--format" => format = args.next().ok_or("--format needs a value")?,
            "--help" | "-h" => {
                println!("Usage: revivor-scan [--project-dir PATH] [--format json|md|pdf|plain-json|plain-html] [--output PATH]");
                return Ok(());
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }

    eprintln!("Revivor Scan: collecting local host and project inventory...");
    let result = scan_local(&project_dir)?;
    eprintln!(
        "Revivor Scan: complete — {} findings, grade {}.",
        result.findings.len(),
        result.grade
    );
    let bytes = match format.as_str() {
        "json" => serde_json::to_vec_pretty(&result)?,
        "md" => report_markdown(&result).into_bytes(),
        "pdf" => report_pdf(&result),
        "plain-json" => plain_english_json(&result)?.into_bytes(),
        "plain-html" => plain_english_html(&result).into_bytes(),
        other => return Err(format!("unsupported format: {other}").into()),
    };
    if let Some(path) = output {
        fs::write(path, bytes)?;
    } else {
        use std::io::Write;
        std::io::stdout().write_all(&bytes)?;
        if !matches!(format.as_str(), "pdf") {
            println!();
        }
    }
    Ok(())
}
