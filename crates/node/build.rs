use std::env;

fn main() {
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let static_crt = env::var("CARGO_CFG_TARGET_FEATURE")
        .unwrap_or_default()
        .split(',')
        .any(|feature| feature == "crt-static");

    // Leave dynamic musl addons compatible with older system loaders.
    if target_os == "linux" && (target_env == "gnu" || (target_env == "musl" && static_crt)) {
        println!("cargo:rustc-link-arg-cdylib=-Wl,-O2");
        println!("cargo:rustc-link-arg-cdylib=-Wl,-z,pack-relative-relocs");
    }

    if target_os == "windows" {
        const ICON: &str = "../cli/assets/logo.ico";
        println!("cargo:rerun-if-changed={ICON}");
        windows_exe_info::icon::icon_ico(ICON);
        windows_exe_info::versioninfo::link_cargo_env();
    }

    napi_build::setup();
}
