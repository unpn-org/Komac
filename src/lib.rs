#![allow(dead_code)]

mod analysis;
mod anthelion;
mod download;
mod environment;
mod github;
mod http_headers;
#[cfg(feature = "cli")]
mod i18n;
mod manifests;
mod match_installers;
#[cfg(feature = "cli")]
mod prompts;
mod read;
#[cfg(feature = "cli")]
mod terminal;
mod traits;
mod update_state;

pub use anthelion::*;
