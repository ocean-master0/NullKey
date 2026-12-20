"""Generate cross-language golden crypto & SQLite V1 fixtures for Rust Phase 1/2 verification.

Reads the legacy Python V1 codebase at `../Advanced Password Manager` in read-only mode
and writes `python_vectors.json` + `v1_sample.db` into this directory.
"""
import base64
import hashlib
import json
import os
import sys
from pathlib import Path

V2_GOLDEN_DIR = Path(__file__).resolve().parent
V1_ROOT = V2_GOLDEN_DIR.parent.parent.parent / "Advanced Password Manager"

if not V1_ROOT.exists():
    raise FileNotFoundError(f"Python V1 root not found at {V1_ROOT}")

sys.path.insert(0, str(V1_ROOT))

# Ensure V1's import-time side effects write only inside a temporary data dir if needed,
# and NEVER touch the real V1 data/passwords.db.
os.environ["DATA_DIR"] = str(V2_GOLDEN_DIR / "_tmp_v1_env")
os.environ["LOG_DIR"] = str(V2_GOLDEN_DIR / "_tmp_v1_env" / "logs")
os.environ["EXPORT_DIR"] = str(V2_GOLDEN_DIR / "_tmp_v1_env" / "exports")

from cryptography.fernet import Fernet  # noqa: E402
from password_manager.core.database import PasswordDatabase  # noqa: E402
from password_manager.core.encryption import (  # noqa: E402
    apply_pepper,
    derive_field_key,
    encode_field,
    encode_password,
    encrypt_2fa_secret,
    encrypt_field,
    encrypt_field_deterministic,
    encrypt_file_content,
    encrypt_password,
    generate_key_from_password,
)
from password_manager.core.password_utils import calculate_password_strength  # noqa: E402
from password_manager.core.storage import (  # noqa: E402
    FIELD_CONTEXT_NOTES,
    FIELD_CONTEXT_NOTE_CONTENT,
    FIELD_CONTEXT_NOTE_TITLE,
    FIELD_CONTEXT_USERNAME,
    FIELD_CONTEXT_WEBSITE,
    create_master_password_hash,
)
from password_manager.services.password_health import analyze_vault_health  # noqa: E402

MASTER_PASSWORD = "correct horse battery staple"
SALT = b"0123456789abcdef"  # 16 bytes
PEPPER = b"P" * 32  # 32 bytes
TOTP_SECRET = "JBSWY3DPEHPK3PXP"


def main() -> None:
    master_key, returned_salt = generate_key_from_password(MASTER_PASSWORD, SALT)
    assert returned_salt == SALT
    key_2fa, _ = generate_key_from_password(MASTER_PASSWORD, SALT, context=b"2fa")

    v1_pwd_blob = encrypt_password("S3cur3!Vault#Pass99", master_key)
    fernet_token = Fernet(base64.urlsafe_b64encode(master_key)).encrypt(b"LegacyFernet!23")

    det_website = encrypt_field_deterministic("github.com", master_key, FIELD_CONTEXT_WEBSITE)
    rand_username = encrypt_field("aarav@example.com", master_key, FIELD_CONTEXT_USERNAME)
    rand_notes = encrypt_field("Primary developer account — 2FA enabled", master_key, FIELD_CONTEXT_NOTES)
    det_note_title = encrypt_field_deterministic("WiFi Home", master_key, FIELD_CONTEXT_NOTE_TITLE)
    rand_note_content = encrypt_field("SSID: HomeNet\nPass: WiFi-Pass-9876!", master_key, FIELD_CONTEXT_NOTE_CONTENT)

    file_ct = encrypt_file_content("Exported secret line 1\nLine 2: unicode päss", "export-pass-123")
    twofa_ct = encrypt_2fa_secret(TOTP_SECRET, MASTER_PASSWORD, SALT)
    argon2_hash = create_master_password_hash(MASTER_PASSWORD, SALT)

    strength_cases = [
        "",
        "abc",
        "12345678",
        "password123",
        "qwertyuiop99",
        "Aa111111",
        "CorrectHorse99",
        "Xk9!mP4$vR7&wQ2*",
        "pässwörd 密码 ",
        "A" * 24 + "1!b",
    ]
    strength_vectors = [
        {"password": p, "score": calculate_password_strength(p)} for p in strength_cases
    ]

    sample_vault_health_input = {
        "github.com": "Xk9!mP4$vR7&wQ2*",
        "gitlab.com": "Xk9!mP4$vR7&wQ2*",
        "weak.example": "123456",
        "empty.example": "",
        "fair.example": "Summer2026!",
    }
    health_report = analyze_vault_health(sample_vault_health_input)

    vectors = {
        "master_password": MASTER_PASSWORD,
        "salt_hex": SALT.hex(),
        "pepper_hex": PEPPER.hex(),
        "pbkdf2_iterations": 600000,
        "derived_keys": {
            "master_key_hex": master_key.hex(),
            "key_2fa_hex": key_2fa.hex(),
            "pepper_hmac_hex": apply_pepper(master_key, PEPPER).hex(),
            "field_website_hex": derive_field_key(master_key, FIELD_CONTEXT_WEBSITE).hex(),
            "field_username_hex": derive_field_key(master_key, FIELD_CONTEXT_USERNAME).hex(),
            "field_notes_hex": derive_field_key(master_key, FIELD_CONTEXT_NOTES).hex(),
            "field_note_title_hex": derive_field_key(master_key, FIELD_CONTEXT_NOTE_TITLE).hex(),
            "field_note_content_hex": derive_field_key(master_key, FIELD_CONTEXT_NOTE_CONTENT).hex(),
        },
        "argon2id_phc_b64": base64.b64encode(argon2_hash).decode("ascii"),
        "ciphertexts": {
            "v1_password_plaintext": "S3cur3!Vault#Pass99",
            "v1_password_b64": encode_password(v1_pwd_blob),
            "fernet_password_plaintext": "LegacyFernet!23",
            "fernet_password_token": fernet_token.decode("utf-8"),
            "v2_website_plaintext": "github.com",
            "v2_website_det_b64": encode_field(det_website),
            "v2_username_plaintext": "aarav@example.com",
            "v2_username_rand_b64": encode_field(rand_username),
            "v2_notes_plaintext": "Primary developer account — 2FA enabled",
            "v2_notes_rand_b64": encode_field(rand_notes),
            "v2_note_title_plaintext": "WiFi Home",
            "v2_note_title_det_b64": encode_field(det_note_title),
            "v2_note_content_plaintext": "SSID: HomeNet\nPass: WiFi-Pass-9876!",
            "v2_note_content_rand_b64": encode_field(rand_note_content),
            "file_password": "export-pass-123",
            "file_plaintext": "Exported secret line 1\nLine 2: unicode päss",
            "file_encrypted_b64": base64.b64encode(file_ct).decode("ascii"),
            "twofa_plaintext": TOTP_SECRET,
            "twofa_encrypted_b64": base64.b64encode(twofa_ct).decode("ascii"),
        },
        "password_strength_vectors": strength_vectors,
        "health_input": sample_vault_health_input,
        "health_report": health_report,
    }

    vectors_path = V2_GOLDEN_DIR / "python_vectors.json"
    vectors_path.write_text(json.dumps(vectors, indent=2, ensure_ascii=False), encoding="utf-8")

    # Build real V1 SQLite sample database
    db_path = V2_GOLDEN_DIR / "v1_sample.db"
    for ext in ("", "-wal", "-shm"):
        p = Path(str(db_path) + ext)
        if p.exists():
            p.unlink()

    db = PasswordDatabase(str(db_path))
    try:
        with db.transaction():
            db.save_master_password_hash(argon2_hash, SALT, commit=False)
            db.save_setting("salt", SALT.hex(), commit=False)
            db.save_setting("twofa_enabled", True, commit=False)
            db.save_setting("twofa_secret_key", base64.b64encode(twofa_ct).decode("ascii"), commit=False)
            db.save_setting("twofa_username", "aarav@example.com", commit=False)
            db.save_setting("sync_auto_sync", False, commit=False)
            db.save_setting("sync_sync_interval", 30, commit=False)

            # Row 1: Full V1 v2-field + v1-password row
            db.add_password(
                website=encode_field(det_website),
                username=encode_field(rand_username),
                encrypted_password=encode_password(v1_pwd_blob),
                notes=encode_field(rand_notes),
                commit=False,
            )

            # Row 2: Legacy plaintext metadata + Fernet password row
            db.add_password(
                website="legacy.example.com",
                username="legacy_user",
                encrypted_password=fernet_token.decode("utf-8"),
                notes="Legacy plaintext note",
                commit=False,
            )

            # Row 3: Corrupted password encrypted with wrong key (tests quarantine)
            wrong_key, _ = generate_key_from_password("wrong-old-master-password", SALT)
            corrupted_blob = encrypt_password("OldSecretPass!", wrong_key)
            db.add_password(
                website=encode_field(encrypt_field_deterministic("broken.example.com", master_key, FIELD_CONTEXT_WEBSITE)),
                username=encode_field(encrypt_field("broken_user", master_key, FIELD_CONTEXT_USERNAME)),
                encrypted_password=encode_password(corrupted_blob),
                notes=encode_field(encrypt_field("Corrupted entry test", master_key, FIELD_CONTEXT_NOTES)),
                commit=False,
            )

            # Notes: one v2 note + one legacy v1 note
            db.add_note(
                encode_field(det_note_title),
                encode_field(rand_note_content),
                commit=False,
            )
            legacy_note_ct = base64.b64encode(encrypt_password("Legacy recovery phrase", master_key)).decode("ascii")
            db.add_note("Old Recovery", legacy_note_ct, commit=False)

            # Backup codes (one unused, one used)
            c1 = base64.b64encode(encrypt_password("CODE-1111-AAAA", master_key)).decode("ascii")
            c2 = base64.b64encode(encrypt_password("CODE-2222-BBBB", master_key)).decode("ascii")
            platform_id = db.create_backup_platform("GitHub", [c1, c2], password_id=1, commit=False)
            codes = db.list_backup_codes(platform_id)
            if len(codes) == 2:
                db.set_backup_code_used(codes[1]["id"], is_used=True, commit=False)

        # Checkpoint WAL so v1_sample.db is self-contained
        db.cursor.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        db.close()

    # Clean up temporary V1 env dir
    import shutil
    tmp_env = V2_GOLDEN_DIR / "_tmp_v1_env"
    if tmp_env.exists():
        shutil.rmtree(tmp_env, ignore_errors=True)

    # Remove WAL/SHM sidecars if empty after close
    for ext in ("-wal", "-shm"):
        p = Path(str(db_path) + ext)
        if p.exists():
            p.unlink()

    sha = hashlib.sha256(vectors_path.read_bytes()).hexdigest()
    db_sha = hashlib.sha256(db_path.read_bytes()).hexdigest()
    print(f"Generated {vectors_path.name} (sha256={sha[:16]}...)")
    print(f"Generated {db_path.name} (sha256={db_sha[:16]}..., size={db_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
