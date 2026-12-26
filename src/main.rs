use anyhow::{Context, Result, ensure};
use clap::Parser;
use license_core::{MAX_LICENSE_BYTES, MAX_MANIFEST_BYTES, verify_with_sequence};
use std::{
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

/// Verify an offline product license using an independently pinned root.
#[derive(Parser)]
#[command(version, disable_help_subcommand = true)]
struct Args {
    /// Trusted root public key file (64 lowercase hex digits).
    #[arg(long)]
    root: PathBuf,
    /// Root-signed public issuer and revocation manifest.
    #[arg(long)]
    manifest: PathBuf,
    /// Expected product identifier from trusted configuration.
    #[arg(long)]
    product: String,
    /// Reject manifest sequences lower than this retained value.
    #[arg(long, default_value_t = 1)]
    min_sequence: u64,
    /// Emit a single JSON object. Contains customer information on success.
    #[arg(long)]
    json: bool,
    /// Signed license file.
    license: PathBuf,
}

fn read(path: &Path, max: usize) -> Result<Vec<u8>> {
    let file = File::open(path).context("cannot open file")?;
    ensure!(file.metadata()?.is_file(), "expected regular file");
    let mut bytes = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= max, "file exceeds size limit");
    Ok(bytes)
}

fn run(args: &Args) -> Result<()> {
    let root = read(&args.root, 66).context("root key")?;
    let root = std::str::from_utf8(&root).context("root key must be UTF-8")?;
    let root = root
        .strip_suffix("\r\n")
        .or_else(|| root.strip_suffix('\n'))
        .unwrap_or(root);
    let manifest = read(&args.manifest, MAX_MANIFEST_BYTES).context("manifest")?;
    let license = read(&args.license, MAX_LICENSE_BYTES).context("license")?;
    let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
    let (license, sequence) = verify_with_sequence(
        root,
        &manifest,
        &license,
        &args.product,
        now,
        args.min_sequence,
    )?;
    let status = if license.expires_at.is_some_and(|end| now >= end) {
        "grace"
    } else {
        "valid"
    };
    let mut output = std::io::stdout().lock();
    if args.json {
        serde_json::to_writer(
            &mut output,
            &serde_json::json!({"status":status,"sequence":sequence,"license":license}),
        )?;
        writeln!(output)?;
    } else {
        writeln!(
            output,
            "{status}  {}  {}  {}  manifest {sequence}",
            license.product, license.edition, license.id
        )?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let args = Args::parse();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if args.json {
                println!(
                    "{}",
                    serde_json::json!({"status":"invalid","error":format!("{error:#}")})
                );
            } else {
                eprintln!("Verification failed: {error:#}");
            }
            ExitCode::FAILURE
        }
    }
}
