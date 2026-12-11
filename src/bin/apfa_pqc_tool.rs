//! Offline companion CLI for `apresentforall` Post-Quantum Encryption:
//! - `apfa_pqc_tool generate-master-key` -> prints a fresh 256-bit OS CSPRNG base64url `PQ_MASTER_KEY`
//! - `apfa_pqc_tool keygen --out <path>` -> creates a `0600` X-Wing (`ML-KEM-768 + X25519`) keypair JSON
//! - `apfa_pqc_tool inspect <bundle.pqc.json>` -> structural inspection of an encrypted GDPR Art. 20 bundle
//! - `apfa_pqc_tool decrypt <bundle.pqc.json> [--secret-key <path> | --passphrase-file <path>] [--out <path>]`
//!   (NEVER accepts passphrases via CLI argv to prevent `/proc/<pid>/cmdline` & shell history leaks!)

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_URL};
use zeroize::Zeroizing;

use apresentforall::adapters::outbound::crypto::export_sealer::{
    ExportKeypairFile, decrypt_export_bundle_with_passphrase, decrypt_export_bundle_with_seed,
    inspect_export_bundle,
};
use apresentforall::adapters::outbound::crypto::os_random_bytes;
use apresentforall::adapters::outbound::crypto::xwing::XWingKeyPair;
use apresentforall::domain::pqc::{
    PQC_ALGORITHM_SUITE_NAME, PQC_MASTER_KEY_BYTES, PQC_XWING_SEED_BYTES,
    PqEncryptedExportBundleView, PqExportMode,
};

const MAX_BUNDLE_INPUT_BYTES: usize = 32 * 1024 * 1024;
const MAX_KEY_FILE_BYTES: usize = 64 * 1024;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let result = match args[0].as_str() {
        "generate-master-key" => cmd_generate_master_key(),
        "keygen" => cmd_keygen(&args[1..]),
        "inspect" => cmd_inspect(&args[1..]),
        "decrypt" => cmd_decrypt(&args[1..]),
        other => Err(format!("unknown subcommand '{other}'. Run with --help.")),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    println!(
        "\
apfa_pqc_tool — Offline Post-Quantum Encryption Utility (ML-KEM-768 + X25519 / IETF X-Wing)

USAGE:
  apfa_pqc_tool generate-master-key
  apfa_pqc_tool keygen --out <keypair.json>
  apfa_pqc_tool inspect <bundle.pqc.json>
  apfa_pqc_tool decrypt <bundle.pqc.json> [--secret-key <keypair.json> | --passphrase-file <file>] [--out <export.json>]

SECURITY NOTES:
  - Passphrases are NEVER accepted on CLI arguments (read from --passphrase-file or stdin).
  - keygen writes private seeds atomically with 0600 permissions and refuses to overwrite existing files."
    );
}

fn cmd_generate_master_key() -> Result<(), String> {
    let key = os_random_bytes::<PQC_MASTER_KEY_BYTES>().map_err(|e| e.to_string())?;
    let encoded = Zeroizing::new(BASE64_URL.encode(&key[..]));
    println!("{}", encoded.as_str());
    Ok(())
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let mut out_path: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                let val = args
                    .get(i)
                    .map(String::as_str)
                    .ok_or_else(|| "--out requires a value".to_owned())?;
                out_path = Some(val);
            }
            flag => return Err(format!("unexpected flag '{flag}'")),
        }
        i += 1;
    }
    let path_str = out_path.ok_or_else(|| "keygen requires --out <keypair.json>".to_owned())?;
    let path = Path::new(path_str);

    let kp = XWingKeyPair::generate().map_err(|e| e.to_string())?;
    let doc = ExportKeypairFile {
        format: "apfa-pqc-xwing-keypair-v1".to_owned(),
        suite: PQC_ALGORITHM_SUITE_NAME.to_owned(),
        public_key_fingerprint: kp.fingerprint_string(),
        public_key_b64: BASE64_STD.encode(kp.public_key_bytes()),
        secret_seed_b64: BASE64_STD.encode(kp.seed_bytes()),
    };
    let mut json = Zeroizing::new(
        serde_json::to_vec_pretty(&doc).map_err(|e| format!("failed to serialize keypair: {e}"))?,
    );
    json.push(b'\n');

    write_new_secret_file(path, &json)?;
    println!("Generated X-Wing (ML-KEM-768 + X25519) keypair at {}", path.display());
    println!("Public key fingerprint: {}", doc.public_key_fingerprint);
    println!("Public key (base64): {}", doc.public_key_b64);
    Ok(())
}

fn cmd_inspect(args: &[String]) -> Result<(), String> {
    let bundle_path = args
        .first()
        .ok_or_else(|| "inspect requires <bundle.pqc.json>".to_owned())?;
    let bundle = read_bundle(Path::new(bundle_path))?;
    let summary = inspect_export_bundle(&bundle).map_err(|e| e.to_string())?;
    let out = serde_json::to_string_pretty(&summary)
        .map_err(|e| format!("failed to format inspection JSON: {e}"))?;
    println!("{out}");
    Ok(())
}

fn cmd_decrypt(args: &[String]) -> Result<(), String> {
    let bundle_path = args
        .first()
        .ok_or_else(|| "decrypt requires <bundle.pqc.json>".to_owned())?;
    let mut secret_key_path: Option<&str> = None;
    let mut passphrase_file: Option<&str> = None;
    let mut out_path: Option<&str> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--secret-key" => {
                i += 1;
                let val = args
                    .get(i)
                    .map(String::as_str)
                    .ok_or_else(|| "--secret-key requires a value".to_owned())?;
                secret_key_path = Some(val);
            }
            "--passphrase-file" => {
                i += 1;
                let val = args
                    .get(i)
                    .map(String::as_str)
                    .ok_or_else(|| "--passphrase-file requires a value".to_owned())?;
                passphrase_file = Some(val);
            }
            "--out" => {
                i += 1;
                let val = args
                    .get(i)
                    .map(String::as_str)
                    .ok_or_else(|| "--out requires a value".to_owned())?;
                out_path = Some(val);
            }
            "--passphrase" => {
                return Err(
                    "refusing --passphrase on CLI argv; use --passphrase-file or stdin instead"
                        .to_owned(),
                );
            }
            flag => return Err(format!("unexpected flag '{flag}'")),
        }
        i += 1;
    }

    if secret_key_path.is_some() && passphrase_file.is_some() {
        return Err("specify either --secret-key or --passphrase-file, never both".to_owned());
    }

    let bundle = read_bundle(Path::new(bundle_path))?;
    let plaintext = match bundle.mode {
        PqExportMode::RecipientPublicKey => {
            let key_file = secret_key_path.ok_or_else(|| {
                "recipient_public_key bundle requires --secret-key <keypair.json>".to_owned()
            })?;
            let raw = Zeroizing::new(read_bounded(Path::new(key_file), MAX_KEY_FILE_BYTES)?);
            let parsed: ExportKeypairFile = serde_json::from_slice(&raw)
                .map_err(|e| format!("failed to parse keypair file: {e}"))?;
            let seed_vec = Zeroizing::new(
                BASE64_STD
                    .decode(parsed.secret_seed_b64.trim().as_bytes())
                    .map_err(|_| "invalid secret_seed_b64 in keypair file".to_owned())?,
            );
            if seed_vec.len() != PQC_XWING_SEED_BYTES {
                return Err("secret_seed_b64 must decode to 32 bytes".to_owned());
            }
            let mut seed = Zeroizing::new([0u8; PQC_XWING_SEED_BYTES]);
            seed.copy_from_slice(&seed_vec);
            decrypt_export_bundle_with_seed(&bundle, &seed).map_err(|e| e.to_string())?
        }
        PqExportMode::Passphrase => {
            if secret_key_path.is_some() {
                return Err(
                    "passphrase bundle cannot be decrypted with --secret-key; provide passphrase via --passphrase-file or stdin".to_owned(),
                );
            }
            let mut raw_pass = if let Some(pf) = passphrase_file {
                let mut bytes = Zeroizing::new(read_bounded(Path::new(pf), 2048)?);
                let owned_vec = std::mem::take(&mut *bytes);
                match String::from_utf8(owned_vec) {
                    Ok(s) => Zeroizing::new(s),
                    Err(e) => {
                        let mut bad = Zeroizing::new(e.into_bytes());
                        bad.clear();
                        return Err("passphrase file must be valid UTF-8".to_owned());
                    }
                }
            } else {
                let mut line = Zeroizing::new(String::new());
                io::stdin()
                    .read_line(&mut line)
                    .map_err(|e| format!("failed to read passphrase from stdin: {e}"))?;
                line
            };
            while raw_pass.ends_with(['\r', '\n']) {
                raw_pass.pop();
            }
            decrypt_export_bundle_with_passphrase(&bundle, &raw_pass)
                .map_err(|e| e.to_string())?
        }
    };

    if let Some(out) = out_path {
        write_new_secret_file(Path::new(out), &plaintext)?;
        println!("Decrypted GDPR Art. 20 export written to {out}");
    } else {
        io::stdout()
            .write_all(&plaintext)
            .map_err(|e| format!("failed to write stdout: {e}"))?;
    }
    Ok(())
}

fn read_bundle(path: &Path) -> Result<PqEncryptedExportBundleView, String> {
    let bytes = read_bounded(path, MAX_BUNDLE_INPUT_BYTES)?;
    serde_json::from_slice(&bytes).map_err(|e| format!("failed to parse export bundle: {e}"))
}

fn read_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("refusing non-regular file {}", path.display()));
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "file {} exceeds maximum permitted size ({max_bytes} bytes)",
            path.display()
        ));
    }
    let file =
        fs::File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take((max_bytes as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!("file {} exceeded maximum size", path.display()));
    }
    Ok(buf)
}

fn write_new_secret_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("failed to create {}: {e}", path.display()))?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(format!("failed to write {}: {e}", path.display()));
    }
    Ok(())
}
