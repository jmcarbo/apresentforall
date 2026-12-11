//! Offline companion CLI for `apresentforall` Post-Quantum Encryption:
//! - `apfa_pqc_tool generate-master-key` -> prints a fresh 256-bit OS CSPRNG base64url `PQ_MASTER_KEY`
//! - `apfa_pqc_tool keygen --out <path>` -> creates a `0600` X-Wing (`ML-KEM-768 + X25519`) keypair JSON
//! - `apfa_pqc_tool inspect <bundle.pqc.json>` -> structural inspection of an encrypted GDPR Art. 20 bundle
//! - `apfa_pqc_tool decrypt <bundle.pqc.json> [--secret-key <path> | --passphrase-file <path>] [--out <path>]`
//!   (NEVER accepts passphrases via CLI argv to prevent `/proc/<pid>/cmdline` & shell history leaks!)

use std::env;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Read, Write};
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
    PQC_ALGORITHM_SUITE_NAME, PQC_MASTER_KEY_BYTES, PQC_MAX_EXPORT_BUNDLE_BYTES,
    PQC_MAX_EXPORT_PASSPHRASE_BYTES, PQC_XWING_SEED_BYTES, PqEncryptedExportBundleView,
    PqExportMode, validate_export_passphrase,
};

const KEYPAIR_FORMAT: &str = "apfa-pqc-xwing-keypair-v1";
const MAX_PASSPHRASE_INPUT_BYTES: usize = PQC_MAX_EXPORT_PASSPHRASE_BYTES + 2; // optional CRLF
const MAX_KEY_FILE_BYTES: usize = 64 * 1024;

fn main() -> ExitCode {
    let args = Zeroizing::new(env::args().skip(1).collect::<Vec<_>>());
    let result = run(&args);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    // Reject both forms before interpreting any argument as a filename. Never echo argv.
    if args
        .iter()
        .any(|arg| arg == "--passphrase" || arg.starts_with("--passphrase="))
    {
        return Err(
            "refusing --passphrase on CLI argv; use --passphrase-file or redirected stdin"
                .to_owned(),
        );
    }
    let Some((command, rest)) = args.split_first() else {
        print_usage();
        return Ok(());
    };
    match command.as_str() {
        "-h" | "--help" => {
            print_usage();
            Ok(())
        }
        "generate-master-key" if rest.is_empty() => cmd_generate_master_key(),
        "keygen" => cmd_keygen(rest),
        "inspect" if rest.len() == 1 => cmd_inspect(rest),
        "decrypt" => cmd_decrypt(rest),
        _ => Err("unknown subcommand or invalid arguments. Run with --help.".to_owned()),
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
  - Passphrases are NEVER accepted on CLI arguments (read from --passphrase-file or redirected stdin).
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
    let [flag, path_str] = args else {
        return Err("keygen requires --out <keypair.json>".to_owned());
    };
    if flag != "--out" {
        return Err("expected --out <keypair.json>".to_owned());
    }
    let path = Path::new(path_str);

    let kp = XWingKeyPair::generate().map_err(|e| e.to_string())?;
    let doc = ExportKeypairFile {
        format: KEYPAIR_FORMAT.to_owned(),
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
    println!(
        "Generated X-Wing (ML-KEM-768 + X25519) keypair at {}",
        path.display()
    );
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

    let mut options = &args[1..];
    while let [flag, value, rest @ ..] = options {
        let path = match flag.as_str() {
            "--secret-key" => &mut secret_key_path,
            "--passphrase-file" => &mut passphrase_file,
            "--out" => &mut out_path,
            _ => return Err("unexpected decrypt argument".to_owned()),
        };
        if value.starts_with("--") || path.replace(value).is_some() {
            return Err(format!("missing or duplicate value for {flag}"));
        }
        options = rest;
    }
    if !options.is_empty() {
        return Err("expected a decrypt option and its value".to_owned());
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
            let raw = read_bounded(Path::new(key_file), MAX_KEY_FILE_BYTES)?;
            let parsed: ExportKeypairFile = serde_json::from_slice(&raw)
                .map_err(|_| "failed to parse keypair file".to_owned())?;
            if parsed.format != KEYPAIR_FORMAT
                || parsed.suite != PQC_ALGORITHM_SUITE_NAME
                || parsed.public_key_b64 != bundle.recipient_public_key_b64
                || parsed.public_key_fingerprint != bundle.recipient_public_key_fingerprint
            {
                return Err("unsupported keypair file or wrong recipient".to_owned());
            }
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
            let bytes = if let Some(pf) = passphrase_file {
                read_bounded(Path::new(pf), MAX_PASSPHRASE_INPUT_BYTES)?
            } else {
                let stdin = io::stdin();
                if stdin.is_terminal() {
                    return Err("refusing to echo a passphrase on a terminal; use --passphrase-file or redirected stdin".to_owned());
                }
                read_passphrase_line(stdin.lock())?
            };
            let passphrase = parse_passphrase(&bytes)?;
            decrypt_export_bundle_with_passphrase(&bundle, passphrase).map_err(|e| e.to_string())?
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
    let bytes = read_bounded(path, PQC_MAX_EXPORT_BUNDLE_BYTES)?;
    serde_json::from_slice(&bytes).map_err(|_| "failed to parse export bundle".to_owned())
}

fn read_passphrase_line(reader: impl BufRead) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_PASSPHRASE_INPUT_BYTES + 1));
    reader
        .take((MAX_PASSPHRASE_INPUT_BYTES + 1) as u64)
        .read_until(b'\n', &mut bytes)
        .map_err(|e| format!("failed to read passphrase from stdin: {e}"))?;
    if bytes.len() > MAX_PASSPHRASE_INPUT_BYTES {
        return Err("passphrase exceeds the maximum length".to_owned());
    }
    Ok(bytes)
}

fn parse_passphrase(bytes: &[u8]) -> Result<&str, String> {
    let line =
        std::str::from_utf8(bytes).map_err(|_| "passphrase must be valid UTF-8".to_owned())?;
    let passphrase = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(line);
    validate_export_passphrase(passphrase).map_err(|e| e.to_string())?;
    Ok(passphrase)
}

fn read_bounded(path: &Path, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>, String> {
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
    let opened = file
        .metadata()
        .map_err(|e| format!("failed to stat opened file: {e}"))?;
    if !opened.is_file() || opened.len() > max_bytes as u64 {
        return Err("input file type or size changed".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
            return Err("input file changed while opening".to_owned());
        }
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(opened.len() as usize + 1));
    file.take((max_bytes as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!("file {} exceeded maximum size", path.display()));
    }
    Ok(buf)
}

fn write_new_secret_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    // Stage in the destination directory with tempfile's Unix mode 0600. A failed
    // write must neither expose a partial private key nor remove another file.
    let parent = path
        .parent()
        .ok_or_else(|| "invalid output path".to_owned())?;
    let mut file = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| format!("failed to create temporary output: {e}"))?;
    file.write_all(bytes)
        .and_then(|()| file.as_file().sync_all())
        .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    file.persist_noclobber(path)
        .map_err(|e| format!("failed to create {}: {}", path.display(), e.error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_passphrase_arguments_without_echoing_them() {
        for args in [
            vec!["decrypt", "bundle", "--passphrase", "private-passphrase"],
            vec!["decrypt", "bundle", "--passphrase=private-passphrase"],
            vec!["inspect", "--passphrase=private-passphrase"],
            vec!["generate-master-key", "--passphrase", "private-passphrase"],
        ] {
            let args = args.into_iter().map(str::to_owned).collect::<Vec<_>>();
            let error = run(&args).unwrap_err();
            assert!(error.contains("refusing --passphrase"));
            assert!(!error.contains("private-passphrase"));
        }
    }

    #[test]
    fn passphrase_input_is_bounded_and_preserves_significant_whitespace() {
        let line = read_passphrase_line(&b"  valid passphrase  \r\nsecond line"[..]).unwrap();
        assert_eq!(parse_passphrase(&line).unwrap(), "  valid passphrase  ");
        assert!(parse_passphrase(b"valid passphrase\n\n").is_err());
        assert!(parse_passphrase(b"valid passphrase\xff").is_err());
        assert!(read_passphrase_line(io::BufReader::new(io::repeat(b'a'))).is_err());
        let max = "🎁".repeat(256);
        let full = format!("{max}\r\n");
        let line = read_passphrase_line(full.as_bytes()).unwrap();
        assert_eq!(parse_passphrase(&line).unwrap(), max);
    }

    #[test]
    fn private_file_creation_is_exclusive_and_restrictive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keypair.json");
        write_new_secret_file(&path, b"private").unwrap();
        assert!(write_new_secret_file(&path, b"replacement").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"private");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}
