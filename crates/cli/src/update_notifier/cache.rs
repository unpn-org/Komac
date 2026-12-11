//! On-disk cache of the most recently seen Komac release, so GitHub is queried
//! at most once per repository per [`CHECK_INTERVAL`].

use std::{
    io,
    path::{Path, PathBuf},
};

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use crate::{
    KOMAC_NAME,
    github::{Repository, rest::latest_release::Release},
};

/// How long a cached release stays valid before GitHub is queried again.
const CHECK_INTERVAL: SignedDuration = SignedDuration::from_secs(24 * 3600);

/// The latest release as of [`checked_at`](Self::checked_at).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedRelease {
    pub checked_at: Timestamp,
    pub tag_name: String,
    pub url: String,
}

impl CachedRelease {
    pub fn new(release: Release, checked_at: Timestamp) -> Self {
        Self {
            checked_at,
            tag_name: release.tag_name,
            url: release.html_url,
        }
    }

    /// Returns true if this release was checked recently enough to be reused
    /// without querying GitHub.
    pub fn is_fresh(&self, now: Timestamp) -> bool {
        now.duration_since(self.checked_at) < CHECK_INTERVAL
    }
}

/// A JSON file in the user's cache directory holding a [`CachedRelease`].
pub struct ReleaseCache {
    path: PathBuf,
}

impl ReleaseCache {
    /// Returns the cache in the platform's cache directory, or `None` if the
    /// platform has no cache directory.
    pub fn new(repository: &Repository) -> Option<Self> {
        dirs::cache_dir().map(|directory| Self::in_directory(&directory, repository))
    }

    fn in_directory(directory: &Path, repository: &Repository) -> Self {
        let owner = repository.owner().to_ascii_lowercase();
        let name = repository.name().to_ascii_lowercase();
        let filename = format!("update-check-{owner}@{name}.json");
        Self {
            path: directory.join(KOMAC_NAME).join(filename),
        }
    }

    /// Loads the cached release. A missing or unreadable cache is treated as
    /// empty.
    pub async fn load(&self) -> Option<CachedRelease> {
        let contents = tokio::fs::read(&self.path).await.ok()?;
        serde_json::from_slice(&contents).ok()
    }

    /// Stores the release, creating the cache directory if needed.
    pub async fn store(&self, release: &CachedRelease) -> io::Result<()> {
        if let Some(parent) = self.path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }

        tokio::fs::write(&self.path, serde_json::to_vec(release)?).await
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    fn cached_release(checked_at: Timestamp) -> CachedRelease {
        CachedRelease {
            checked_at,
            tag_name: "v2.18.0".to_owned(),
            url: "https://github.com/octocat/komac/releases/tag/v2.18.0".to_owned(),
        }
    }

    #[rstest]
    #[case::just_checked(SignedDuration::ZERO, true)]
    #[case::within_interval(SignedDuration::from_secs(23 * 3600), true)]
    #[case::at_interval(SignedDuration::from_secs(24 * 3600), false)]
    #[case::long_ago(SignedDuration::from_secs(7 * 24 * 3600), false)]
    fn freshness(#[case] age: SignedDuration, #[case] expected: bool) {
        let now = Timestamp::now();

        assert_eq!(cached_release(now - age).is_fresh(now), expected);
    }

    #[tokio::test]
    async fn caches_releases_by_repository() {
        let directory = tempfile::tempdir().unwrap();
        let cache =
            ReleaseCache::in_directory(directory.path(), &Repository::new("Octocat", "Komac"));
        let same_repo =
            ReleaseCache::in_directory(directory.path(), &Repository::new("octocat", "komac"));
        let other_repo =
            ReleaseCache::in_directory(directory.path(), &Repository::new("monalisa", "komac"));
        let release = cached_release(Timestamp::now());

        assert_eq!(cache.load().await, None);

        cache.store(&release).await.unwrap();

        assert_eq!(same_repo.load().await, Some(release));
        assert_eq!(other_repo.load().await, None);
    }
}
