//! Checks GitHub for a newer Komac release and notifies the user on stderr.
//!
//! The check runs in the background while a command executes and is cached
//! for 24 hours. It is skipped entirely in CI, when stderr is not a terminal,
//! when [`DISABLE_ENV`] is set, or when the build has no GitHub repository.

mod cache;
mod notice;

use std::{
    env,
    io::{IsTerminal, stderr},
    time::Duration,
};

use anstream::eprintln;
use color_eyre::eyre::Result;
use jiff::Timestamp;
use komac_core::build_info;
use secrecy::SecretString;
use tokio::task::JoinHandle;
use tracing::debug;

use self::{
    cache::{CachedRelease, ReleaseCache},
    notice::UpdateNotice,
};
use crate::{
    commands::Commands,
    environment::CI,
    github::{Repository, client::GitHub},
};

/// Set to any value to disable update notifications.
const DISABLE_ENV: &str = "KOMAC_NO_UPDATE_NOTIFIER";

/// How long to wait for an unfinished check once the command has completed.
const GRACE_PERIOD: Duration = Duration::from_secs(1);

/// A background check for a newer Komac release.
pub struct UpdateNotifier(Option<JoinHandle<Result<CachedRelease>>>);

impl UpdateNotifier {
    /// Starts checking for a newer release in the background, unless update
    /// notifications are disabled or unsuitable for `command`.
    pub fn start(command: &Commands) -> Self {
        if !is_enabled(command) {
            return Self(None);
        }
        let repository = build_info::REPOSITORY.and_then(|name| name.parse::<Repository>().ok());
        Self(
            repository
                .map(|repository| tokio::spawn(async move { latest_release(&repository).await })),
        )
    }

    /// Waits briefly for the check to finish and prints a notice if a newer
    /// release is available. Failures are logged at debug level only, so they
    /// never affect the command's outcome.
    pub async fn finish(self) {
        let Some(handle) = self.0 else {
            return;
        };

        let release = match tokio::time::timeout(GRACE_PERIOD, handle).await {
            Ok(Ok(Ok(release))) => release,
            Ok(Ok(Err(error))) => return debug!("Update check failed: {error}"),
            Ok(Err(error)) => return debug!("Update check task failed: {error}"),
            Err(_) => return debug!("Update check did not finish in time"),
        };

        if let Some(notice) = UpdateNotice::new(build_info::VERSION, &release) {
            eprintln!();
            eprintln!("{notice}");
        }
    }
}

fn is_enabled(command: &Commands) -> bool {
    env::var_os(DISABLE_ENV).is_none()
        && !*CI
        && stderr().is_terminal()
        && !matches!(command, Commands::Complete(_))
}

/// Returns the latest release from the cache if it is fresh, or from GitHub
/// otherwise.
async fn latest_release(repository: &Repository) -> Result<CachedRelease> {
    let cache = ReleaseCache::new(repository);

    if let Some(cache) = &cache
        && let Some(release) = cache.load().await
        && release.is_fresh(Timestamp::now())
    {
        return Ok(release);
    }

    let token = env::var("GITHUB_TOKEN")
        .ok()
        .filter(|token| !token.is_empty())
        .map(SecretString::from);

    let release = GitHub::with_optional_token(token.as_ref())?
        .get_latest_release(repository.owner(), repository.name())
        .await?;

    let release = CachedRelease::new(release, Timestamp::now());

    if let Some(cache) = &cache
        && let Err(error) = cache.store(&release).await
    {
        debug!("Failed to cache latest release: {error}");
    }

    Ok(release)
}
