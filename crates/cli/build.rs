const ICON: &str = "assets/logo.ico";

/// The translations, which the `fl!` macro checks at compile time but Cargo doesn't otherwise know
/// to recompile for when they change
const TRANSLATIONS: [&str; 2] = ["i18n", "i18n.toml"];

fn main() {
    println!("cargo:rerun-if-changed={ICON}");
    for path in TRANSLATIONS {
        println!("cargo:rerun-if-changed={path}");
    }
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let static_crt = std::env::var("CARGO_CFG_TARGET_FEATURE")
        .unwrap_or_default()
        .split(',')
        .any(|feature| feature == "crt-static");

    // Pack relocation metadata. GNU builds require glibc 2.36+;
    // static musl builds use the toolchain's RELR-capable CRT.
    if target_os == "linux" && (target_env == "gnu" || (target_env == "musl" && static_crt)) {
        // Enable the ELF linker's string merging and branch-chain optimizations.
        println!("cargo:rustc-link-arg=-Wl,-O2");
        println!("cargo:rustc-link-arg=-Wl,-z,pack-relative-relocs");
    }

    if target_os == "linux" {
        // Keep folding scoped to the CLI to preserve addon performance.
        println!("cargo:rustc-link-arg-bin=komac=-Wl,--icf=safe");

        if target_env == "musl" && static_crt {
            // musl-gcc injects an interpreter even for non-PIE static links.
            // The standalone CLI must also run on hosts without musl installed.
            println!("cargo:rustc-link-arg-bin=komac=-Wl,--no-dynamic-linker");
        }
    }

    if target_os == "windows" {
        windows_exe_info::icon::icon_ico(ICON);
        let mut version_info = windows_exe_info::versioninfo::VersionInfo::from_cargo_env();
        for file in &mut version_info.file_info {
            file.internal_name = "komac".into();
            file.original_filename = "komac.exe".into();
            file.product_name = "komac".into();
        }
        version_info
            .link()
            .expect("failed to link Windows version information");
    }
}
