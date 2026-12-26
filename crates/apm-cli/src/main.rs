//! Standalone maintenance, migration, and diagnostics CLI (replaces tools/*.py & migrate.py).

mod env_injector;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use env_injector::{
    collect_env_templates, resolve_env_templates, resolve_run_db_path,
    spawn_child_with_injected_env, templates_need_vault, unlock_vault_session_for_run,
};

use apm_core::auth::VaultSession;
use apm_core::config::AppConfig;
use apm_core::db::Database;
use apm_core::fs_security::restrict_file_to_owner;
use apm_core::migration::migrate_v1_database_if_needed;
use apm_core::vault::load_or_create_pepper;
use apm_crypto::envelope::encrypt_pq_file;
use apm_crypto::pqc::{HybridKemKeypair, HybridSigningKeypair};
use apm_services::export::{
    ExportScope, ExportTargetFormat, decrypt_exported_file, decrypt_exported_file_with_vault,
    export_vault_with_gate,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use clap::{Parser, Subcommand, ValueEnum};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "apm-cli",
    version,
    about = "NullKey — Vault Diagnostics, Backup & PQC Migration CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Display vault database statistics, schema version, and settings summary.
    Status {
        #[arg(long, default_value = "data/passwords.db")]
        db: PathBuf,
    },
    /// Validate SQLite integrity, required tables, and master_auth verifier.
    Verify {
        #[arg(long, default_value = "data/passwords.db")]
        db: PathBuf,
    },
    /// Migrate a Python V1 vault database atomically to V2 Post-Quantum format.
    Migrate {
        #[arg(long, default_value = "data/passwords.db")]
        db: PathBuf,
        #[arg(long)]
        pepper: Option<PathBuf>,
        #[arg(long)]
        master_password: Option<String>,
    },
    /// Create a consistent SQLite online backup artifact.
    Backup {
        #[arg(long, default_value = "data/passwords.db")]
        db: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Restore live vault database from a validated backup artifact.
    Restore {
        #[arg(long, default_value = "data/passwords.db")]
        db: PathBuf,
        #[arg(long)]
        from: PathBuf,
        #[arg(long)]
        snapshot: Option<PathBuf>,
    },
    /// Generate a standalone Hybrid ML-KEM-1024 + ML-DSA-65 identity keypair (public JSON + password-sealed secret keystore).
    PqKeygen {
        #[arg(long, default_value = "data")]
        out_dir: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Export passwords/notes to APMPQ1 TXT, AES-256 PDF, or signed PQVault archive.
    Export {
        #[arg(long, default_value = "data/passwords.db")]
        db: PathBuf,
        #[arg(long, value_enum, default_value_t = CliExportFormat::Pqvault)]
        format: CliExportFormat,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = true)]
        include_notes: bool,
        #[arg(long)]
        master_password: Option<String>,
        #[arg(long)]
        export_password: Option<String>,
    },
    /// Decrypt a V2 APMPQ1, PQVault, PDF, or V1 (0x01 / Fernet) exported file to stdout or output file.
    DecryptExport {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        master_password: Option<String>,
        #[arg(long, default_value_t = 600_000)]
        iterations: u32,
    },
    /// Spawn a command with vault `nk://` references injected directly into child-process RAM env vars.
    Run {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long = "env-file", short = 'e')]
        env_files: Vec<PathBuf>,
        #[arg(long)]
        master_password: Option<String>,
        #[arg(long, default_value_t = false)]
        no_mask_output: bool,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
}

#[derive(Copy, Clone, ValueEnum)]
enum CliExportFormat {
    Txt,
    Pdf,
    Pqvault,
}

fn enforce_cli_twofa_if_enabled(session: &VaultSession) -> Result<(), Box<dyn std::error::Error>> {
    let mut tfa = apm_services::twofa::TwoFactorService::new();
    let status = tfa.load(&session.db, session.dek())?;
    if status.enabled {
        let code = read_secret(None, "2FA TOTP Code: ")?;
        if !tfa.verify_login_code(code.trim())? {
            return Err("Invalid 2FA TOTP code.".into());
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    apm_core::crash_report::install_panic_hook(PathBuf::from("logs"), "apm_cli_panic");
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn ensure_existing_file(path: &Path, label: &str) -> Result<(), Box<dyn std::error::Error>> {
    if !path.is_file() {
        return Err(format!("{label} does not exist: {}", path.display()).into());
    }
    Ok(())
}

fn read_secret(
    cli_arg: Option<String>,
    prompt: &str,
) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    match cli_arg {
        Some(s) => {
            eprintln!(
                "warning: secret passed as CLI argument may be visible to other processes; omit the flag to use an interactive prompt instead."
            );
            Ok(Zeroizing::new(s))
        }
        None => Ok(Zeroizing::new(rpassword::prompt_password(prompt)?)),
    }
}

fn run(cli: Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    match cli.command {
        Commands::Status { db } => {
            ensure_existing_file(&db, "vault database")?;
            let database = Database::open(&db)?;
            let stats = database.get_statistics()?;
            let twofa_enabled: bool = database.get_setting("twofa_enabled")?.unwrap_or(false);
            println!("Database: {}", database.db_path().display());
            println!("  Schema version:        v{}", stats.schema_version);
            println!("  Passwords:             {}", stats.total_passwords);
            println!("  Secure notes:          {}", stats.total_notes);
            println!("  Backup code platforms: {}", stats.backup_platforms);
            println!(
                "  Codes available/used:  {}/{}",
                stats.backup_codes_available, stats.backup_codes_used
            );
            println!("  2FA enabled:           {}", twofa_enabled);
            println!("  Size (bytes):          {}", stats.db_size_bytes);
        }
        Commands::Verify { db } => {
            ensure_existing_file(&db, "vault database")?;
            let stats = Database::validate_vault_backup(&db)?;
            println!("Verified OK: {}", db.display());
            println!("{}", serde_json::to_string_pretty(&stats)?);
        }
        Commands::Migrate {
            db,
            pepper,
            master_password,
        } => {
            ensure_existing_file(&db, "vault database")?;
            let pwd = read_secret(master_password, "Master Password: ")?;
            let cfg = AppConfig::for_db_file(&db);
            cfg.paths.ensure_dirs()?;
            // Default pepper path to `<db_dir>/pepper.key` so migrations from another CWD never mis-seal (`BUG-033`).
            let pepper_path = pepper.unwrap_or_else(|| cfg.paths.pepper_file());
            let database = Database::open(&db)?;
            let pepper_bytes = load_or_create_pepper(&pepper_path)?;
            let report = migrate_v1_database_if_needed(&database, &cfg, &pwd, &pepper_bytes)?;
            let _ = database.ensure_v3_schema_columns();
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::Backup { db, out } => {
            ensure_existing_file(&db, "vault database")?;
            let database = Database::open(&db)?;
            let stats = database.create_vault_backup(&out)?;
            println!("Backup created: {}", out.display());
            println!("{}", serde_json::to_string_pretty(&stats)?);
        }
        Commands::Restore { db, from, snapshot } => {
            ensure_existing_file(&db, "target vault database")?;
            ensure_existing_file(&from, "backup artifact")?;
            let database = Database::open(&db)?;
            let stats = database.restore_vault_backup(&from, snapshot.as_deref())?;
            println!("Restore verified OK: {}", db.display());
            println!("{}", serde_json::to_string_pretty(&stats)?);
        }
        Commands::PqKeygen {
            out_dir,
            passphrase,
        } => {
            let pass = read_secret(passphrase, "Keystore Passphrase: ")?;
            if pass.trim().is_empty() {
                return Err("keystore passphrase cannot be empty".into());
            }
            std::fs::create_dir_all(&out_dir)?;
            let kem = HybridKemKeypair::generate();
            let sig = HybridSigningKeypair::generate();
            let kem_secret = kem.to_secret_bytes()?;
            let sig_secret = sig.to_secret_bytes();

            let pub_json = serde_json::json!({
                "version": "3.0",
                "mlkem1024_pk_b64": STANDARD.encode(&kem.public_key().mlkem1024_pk),
                "x25519_pk_b64": STANDARD.encode(kem.public_key().x25519_pk),
                "mldsa65_vk_b64": STANDARD.encode(&sig.verifying_key().mldsa65_vk),
                "ed25519_vk_b64": STANDARD.encode(sig.verifying_key().ed25519_vk),
            });
            let secret_json = Zeroizing::new(serde_json::to_vec(&serde_json::json!({
                "version": "3.0",
                "kem_secret_b64": STANDARD.encode(&*kem_secret),
                "sig_secret_b64": STANDARD.encode(&*sig_secret),
            }))?);
            let sealed_secret = encrypt_pq_file(&secret_json, &pass)?;

            let pub_path = out_dir.join("pq_public.json");
            let sec_path = out_dir.join("pq_secret.enc");
            std::fs::write(&pub_path, serde_json::to_string_pretty(&pub_json)?)?;
            let sec_tmp = out_dir.join(format!(
                ".pq_secret.{}.tmp",
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(apm_crypto::memlock::random_bytes::<16>()?)
            ));
            {
                use std::io::Write;
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let mut f = opts.open(&sec_tmp)?;
                f.write_all(&sealed_secret)?;
                f.sync_all()?;
            }
            if !restrict_file_to_owner(&sec_tmp) {
                let _ = std::fs::remove_file(&sec_tmp);
                return Err("Failed restricting ACL on PQ secret keystore staging file.".into());
            }
            apm_core::fs_security::replace_file_safely(&sec_tmp, &sec_path)?;
            println!(
                "Generated Hybrid PQ identity: public={} secret={}",
                pub_path.display(),
                sec_path.display()
            );
        }
        Commands::Export {
            db,
            format,
            out,
            include_notes,
            master_password,
            export_password,
        } => {
            ensure_existing_file(&db, "vault database")?;
            let cfg = AppConfig::for_db_file(&db);
            cfg.paths.ensure_dirs()?;
            let master_pwd = read_secret(master_password, "Master Password: ")?;
            let target_fmt = match format {
                CliExportFormat::Txt => ExportTargetFormat::EncryptedTxt,
                CliExportFormat::Pdf => ExportTargetFormat::EncryptedPdf,
                CliExportFormat::Pqvault => ExportTargetFormat::PqVault,
            };
            let export_pwd = match target_fmt {
                ExportTargetFormat::PqVault => Zeroizing::new(String::new()),
                ExportTargetFormat::EncryptedTxt | ExportTargetFormat::EncryptedPdf => {
                    read_secret(export_password, "Export File Password: ")?
                }
            };
            let session = VaultSession::unlock(&cfg, &master_pwd)?;
            enforce_cli_twofa_if_enabled(&session)?;
            let count = export_vault_with_gate(
                &session,
                &master_pwd,
                &export_pwd,
                &ExportScope::All,
                target_fmt,
                include_notes,
                &out,
            )?;
            println!("Exported {count} entries to {}", out.display());
        }
        Commands::DecryptExport {
            input,
            out,
            password,
            db,
            master_password,
            iterations,
        } => {
            ensure_existing_file(&input, "encrypted export file")?;
            let is_pqvault = input
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("pqvault"));

            let plaintext = if let Some(db_path) = db {
                ensure_existing_file(&db_path, "vault database")?;
                let master_pwd = read_secret(master_password, "Vault Master Password: ")?;
                let file_pwd = if is_pqvault && password.is_none() {
                    Zeroizing::new(String::new())
                } else {
                    read_secret(password, "Decryption Password: ")?
                };
                let cfg = AppConfig::for_db_file(&db_path);
                let session = VaultSession::unlock(&cfg, &master_pwd)?;
                enforce_cli_twofa_if_enabled(&session)?;
                decrypt_exported_file_with_vault(
                    &input,
                    &file_pwd,
                    iterations,
                    Some(session.keys()),
                )?
            } else {
                let pwd = read_secret(password, "Decryption Password: ")?;
                decrypt_exported_file(&input, &pwd, iterations)?
            };

            match out {
                Some(dest) => {
                    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
                    let staging = parent.join(format!(
                        ".nkout.{}.tmp",
                        base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .encode(apm_crypto::memlock::random_bytes::<16>()?)
                    ));
                    {
                        use std::io::Write;
                        let mut opts = std::fs::OpenOptions::new();
                        opts.write(true).create_new(true);
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::OpenOptionsExt;
                            opts.mode(0o600);
                        }
                        let mut f = opts.open(&staging)?;
                        f.write_all(plaintext.as_bytes())?;
                        f.sync_all()?;
                    }
                    if !restrict_file_to_owner(&staging) {
                        let _ = std::fs::remove_file(&staging);
                        return Err(
                            "Failed restricting ACL on decrypted export staging file.".into()
                        );
                    }
                    if let Err(e) = apm_core::fs_security::replace_file_safely(&staging, &dest) {
                        let _ = std::fs::remove_file(&staging);
                        return Err(Box::new(e));
                    }
                    println!("Decrypted file written to {}", dest.display());
                }
                None => println!("{}", *plaintext),
            }
        }
        Commands::Run {
            db,
            profile,
            env_files,
            master_password,
            no_mask_output,
            command,
        } => {
            if let Some(ref explicit_db) = db {
                ensure_existing_file(explicit_db, "vault database")?;
            }
            let templates = collect_env_templates(&env_files)?;
            let (resolved_env, secrets_for_mask) = if templates_need_vault(&templates) {
                let db_path = resolve_run_db_path(db, profile.as_deref())?;
                let master_pwd = read_secret(master_password, "Master Password: ")?;
                let session = unlock_vault_session_for_run(&db_path, &master_pwd)?;
                enforce_cli_twofa_if_enabled(&session)?;
                drop(master_pwd);
                let pair = resolve_env_templates(&session, &templates)?;
                drop(session);
                pair
            } else {
                let map: HashMap<String, Zeroizing<String>> = templates
                    .into_iter()
                    .map(|(k, v)| (k, Zeroizing::new(v)))
                    .collect();
                (map, Vec::new())
            };

            let code = spawn_child_with_injected_env(
                &command,
                resolved_env,
                secrets_for_mask,
                no_mask_output,
            )?;
            let exit_u8 = u8::try_from(code).unwrap_or(1);
            return Ok(ExitCode::from(exit_u8));
        }
    }
    Ok(ExitCode::SUCCESS)
}
