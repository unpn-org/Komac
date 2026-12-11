//! Build metadata shared by Komac's CLI and Node bindings.

/// Semantic version inherited from the workspace package.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Version label with the abbreviated build commit and its date when available.
pub const DISPLAY_VERSION: &str = concat!(
    "v",
    env!("CARGO_PKG_VERSION"),
    env!("KOMAC_BUILD_VERSION_SUFFIX")
);

/// Git commit used to build Komac, when available.
pub const COMMIT: Option<&str> = nonempty(env!("KOMAC_BUILD_COMMIT"));

/// GitHub repository configured as the build checkout's origin, when available.
pub const REPOSITORY: Option<&str> = nonempty(env!("KOMAC_BUILD_REPOSITORY"));

const fn nonempty(value: &str) -> Option<&str> {
    if value.is_empty() { None } else { Some(value) }
}
