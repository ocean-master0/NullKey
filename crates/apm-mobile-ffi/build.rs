fn main() {
    // Enforce 16 KB ELF LOAD segment alignment for Android 15/16 devices (`PAGE_SIZE = 16384`).
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "android" {
        println!("cargo:rustc-link-arg=-Wl,-z,max-page-size=16384");
        println!("cargo:rustc-link-arg=-Wl,-z,common-page-size=16384");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
