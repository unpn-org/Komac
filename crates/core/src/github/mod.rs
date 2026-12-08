pub mod client;
mod error;
pub mod graphql;
mod local;
pub mod move_package;
pub mod package;
mod repository;
pub mod rest;
pub mod retry;
pub mod utils;

pub use error::GitHubError;
pub use repository::{Repository, RepositoryParseError, set_upstream, upstream};

pub const MICROSOFT: &str = "microsoft";
pub const WINGET_PKGS: &str = "winget-pkgs";
pub const GITHUB_HOST: &str = "github.com";

use std::{env, sync::OnceLock};

static GITHUB_REF: OnceLock<String> = OnceLock::new();

pub fn set_github_ref(reference: String) {
    let _ = GITHUB_REF.set(reference);
}

pub fn github_ref() -> &'static str {
    GITHUB_REF.get_or_init(|| {
        env::var("KOMAC_GITHUB_REF")
            .ok()
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "HEAD".to_owned())
    })
}
