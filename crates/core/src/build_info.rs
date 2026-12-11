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
pub const COMMIT: Option<&str> = {
    let commit = env!("KOMAC_BUILD_COMMIT");
    if commit.is_empty() {
        None
    } else {
        Some(commit)
    }
};
