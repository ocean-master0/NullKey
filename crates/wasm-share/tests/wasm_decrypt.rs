use wasm_share::{DEFAULT_SHARE_PBKDF2_ITERATIONS, decrypt_share_blob, encrypt_share_blob};

#[test]
fn share_blob_roundtrip_and_tamper_rejection() {
    let salt = [0x11u8; 16];
    let nonce = [0x22u8; 12];
    let key = "fragment-secret-key-pq-v2";
    let plaintext = "=== SECURE PASSWORD SHARE ===\nWebsite: github.com\nPassword: P@ssw0rd!987\n";

    let blob = encrypt_share_blob(plaintext, key, &salt, &nonce, 1_000).expect("encrypt ok");
    let decoded = decrypt_share_blob(&blob, key, 1_000).expect("decrypt ok");
    assert_eq!(&*decoded, plaintext);

    assert!(decrypt_share_blob(&blob, "wrong-key", 1_000).is_err());

    let mut tampered = blob.clone();
    tampered.replace_range(0..1, if tampered.starts_with('A') { "B" } else { "A" });
    assert!(decrypt_share_blob(&tampered, key, 1_000).is_err());
    assert_eq!(DEFAULT_SHARE_PBKDF2_ITERATIONS, 600_000);
}

#[test]
fn compiled_wasm_module_executes_real_browser_decryption_via_node() {
    let wasm_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../apm-services/assets/wasm_share.wasm");
    let wasm_bytes = std::fs::read(&wasm_path).expect("wasm_share.wasm must exist");
    assert!(wasm_bytes.starts_with(b"\0asm\x01\x00\x00\x00"));

    // Encrypt on Rust host with fast 1_000 test iterations, then decrypt inside Node's WebAssembly engine!
    let salt = [0xABu8; 16];
    let nonce = [0xCDu8; 12];
    let fragment_key = "test-fragment-key-v2-e2ee";
    let plaintext = "github.com :: top-secret-token-2026";
    let encrypted_b64 = encrypt_share_blob(plaintext, fragment_key, &salt, &nonce, 1_000).unwrap();

    let script = r#"
const fs = require('fs');
(async () => {
  const [wasmPath, blob, key, iterStr] = process.argv.slice(1);
  const wasmBytes = fs.readFileSync(wasmPath);
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const wasm = instance.exports;
  const enc = new TextEncoder();
  const blobU8 = enc.encode(blob);
  const keyU8 = enc.encode(key);
  const bPtr = wasm.wasm_alloc(blobU8.length);
  const kPtr = wasm.wasm_alloc(keyU8.length);
  const outLenPtr = wasm.wasm_alloc(4);
  new Uint8Array(wasm.memory.buffer, bPtr, blobU8.length).set(blobU8);
  new Uint8Array(wasm.memory.buffer, kPtr, keyU8.length).set(keyU8);
  const outPtr = wasm.wasm_decrypt_share(bPtr, blobU8.length, kPtr, keyU8.length, Number(iterStr), outLenPtr);
  wasm.wasm_free(bPtr, blobU8.length);
  wasm.wasm_free(kPtr, keyU8.length);
  const outLen = new DataView(wasm.memory.buffer).getUint32(outLenPtr, true);
  wasm.wasm_free(outLenPtr, 4);
  if (outPtr === 0) process.exit(2);
  const ptSlice = new Uint8Array(wasm.memory.buffer, outPtr, outLen);
  const pt = new TextDecoder().decode(ptSlice);
  wasm.wasm_free(outPtr, outLen);
  process.stdout.write(pt);
})();
"#;

    let output = std::process::Command::new("node")
        .arg("-e")
        .arg(script)
        .arg(&wasm_path)
        .arg(&encrypted_b64)
        .arg(fragment_key)
        .arg("1000")
        .output()
        .expect("node executable must run wasm test");

    assert!(
        output.status.success(),
        "node WASM execution failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), plaintext);

    // Negative WASM paths (`BUG-068`): wrong key, corrupted blob, and zero iterations must return 0 (null ptr).
    let neg_script = r#"
const fs = require('fs');
(async () => {
  const [wasmPath, blob, key, iterStr] = process.argv.slice(1);
  const wasmBytes = fs.readFileSync(wasmPath);
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const wasm = instance.exports;
  const enc = new TextEncoder();
  const blobU8 = enc.encode(blob);
  const keyU8 = enc.encode(key);
  const bPtr = wasm.wasm_alloc(Math.max(1, blobU8.length));
  const kPtr = wasm.wasm_alloc(Math.max(1, keyU8.length));
  const outLenPtr = wasm.wasm_alloc(4);
  if (blobU8.length > 0) new Uint8Array(wasm.memory.buffer, bPtr, blobU8.length).set(blobU8);
  if (keyU8.length > 0) new Uint8Array(wasm.memory.buffer, kPtr, keyU8.length).set(keyU8);
  const outPtr = wasm.wasm_decrypt_share(bPtr, blobU8.length, kPtr, keyU8.length, Number(iterStr), outLenPtr);
  wasm.wasm_free(bPtr, Math.max(1, blobU8.length));
  wasm.wasm_free(kPtr, Math.max(1, keyU8.length));
  wasm.wasm_free(outLenPtr, 4);
  process.exit(outPtr === 0 ? 0 : 1);
})();
"#;

    // Wrong key -> null ptr (exit 0)
    let neg_key = std::process::Command::new("node")
        .arg("-e")
        .arg(neg_script)
        .arg(&wasm_path)
        .arg(&encrypted_b64)
        .arg("wrong-fragment-key")
        .arg("1000")
        .output()
        .unwrap();
    assert!(
        neg_key.status.success(),
        "WASM unexpectedly decrypted with wrong key"
    );

    // Corrupted blob -> null ptr (exit 0)
    let neg_corrupt = std::process::Command::new("node")
        .arg("-e")
        .arg(neg_script)
        .arg(&wasm_path)
        .arg("!!!not-base64!!!")
        .arg(fragment_key)
        .arg("1000")
        .output()
        .unwrap();
    assert!(
        neg_corrupt.status.success(),
        "WASM unexpectedly accepted invalid base64"
    );

    // Zero iterations -> null ptr (exit 0)
    let neg_zero_iter = std::process::Command::new("node")
        .arg("-e")
        .arg(neg_script)
        .arg(&wasm_path)
        .arg(&encrypted_b64)
        .arg(fragment_key)
        .arg("0")
        .output()
        .unwrap();
    assert!(
        neg_zero_iter.status.success(),
        "WASM unexpectedly accepted 0 iterations"
    );
}

#[test]
fn v2_hkdf_and_pbkdf2_roundtrip_and_bounds() {
    use wasm_share::{
        MAX_SHARE_V2_PBKDF2_ITERATIONS, decrypt_share_blob_v2_hkdf, decrypt_share_blob_v2_pbkdf2,
        encrypt_share_blob_v2_hkdf, encrypt_share_blob_v2_pbkdf2,
    };

    let salt = [0x55u8; 24];
    let nonce = [0x66u8; 12];
    let frag = [0x77u8; 32];
    let msg = "api-token-hkdf-v2-secret";

    let ct = encrypt_share_blob_v2_hkdf(msg, &frag, &salt, &nonce).unwrap();
    let pt = decrypt_share_blob_v2_hkdf(&ct, &frag, &salt).unwrap();
    assert_eq!(pt.as_str(), msg);
    assert!(decrypt_share_blob_v2_hkdf(&ct, &[0x99u8; 32], &salt).is_err());
    assert!(encrypt_share_blob_v2_hkdf(msg, &frag, &[1u8; 8], &nonce).is_err());

    let p_ct = encrypt_share_blob_v2_pbkdf2(msg, "passphrase-123", &salt, &nonce, 1_000).unwrap();
    let p_pt = decrypt_share_blob_v2_pbkdf2(&p_ct, "passphrase-123", &salt, 1_000).unwrap();
    assert_eq!(p_pt.as_str(), msg);
    assert!(
        encrypt_share_blob_v2_pbkdf2(
            msg,
            "passphrase-123",
            &salt,
            &nonce,
            MAX_SHARE_V2_PBKDF2_ITERATIONS + 1,
        )
        .is_err()
    );
}
