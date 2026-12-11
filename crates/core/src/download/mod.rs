mod downloader;
mod downloads;
mod file;
mod pre_download;

use std::fmt;

pub use downloader::{ContentTypeError, DownloadProgress, DownloadStatusError, Downloader};
pub use downloads::Downloads;
pub use file::DownloadedFile;
use jiff::{civil::Date, fmt::rfc2822};
pub use pre_download::PreDownload;
use reqwest::{Response, header::LAST_MODIFIED};
use winget_types::installer::Architecture;

use crate::{analysis::extensions::FileExtension, manifests::Url};

#[derive(Debug)]
pub struct Download {
    url: Url,
    file_name: String,
    pub response: Option<Response>,
}

impl Download {
    /// Creates a new [`Download`] from a [`Url`], a file name, and a [`Response`].
    #[must_use]
    #[inline]
    pub const fn new(url: Url, file_name: String, response: Response) -> Self {
        Self {
            url,
            file_name,
            response: Some(response),
        }
    }

    /// Returns a reference to the download's [`Url`].
    #[must_use]
    #[inline]
    pub const fn url(&self) -> &Url {
        &self.url
    }

    /// Returns a mutable reference to the download's [`Url`].
    #[inline]
    pub const fn url_mut(&mut self) -> &mut Url {
        &mut self.url
    }

    #[must_use]
    #[inline]
    pub fn file_name(&self) -> &str {
        &self.file_name
    }

    #[must_use]
    #[inline]
    pub fn into_url(self) -> Url {
        self.url
    }

    #[must_use]
    pub fn architecture(&self) -> Option<Architecture> {
        Self::architecture_for(&self.url, &self.file_name)
    }

    fn architecture_for(url: &Url, file_name: &str) -> Option<Architecture> {
        url.override_architecture().or_else(|| {
            if matches!(
                file_name.parse(),
                Ok(FileExtension::MsixBundle | FileExtension::AppxBundle)
            ) {
                None
            } else {
                Architecture::from_url(url.as_str())
            }
        })
    }

    /// Returns the last modified response header as a [`Date`].
    #[must_use]
    pub fn last_modified(&self) -> Option<Date> {
        self.response.as_ref().and_then(|response| {
            response
                .headers()
                .get(LAST_MODIFIED)
                .and_then(|last_modified| last_modified.to_str().ok())
                .and_then(|last_modified| rfc2822::parse(last_modified).ok())
                .map(|date_time| date_time.date())
        })
    }

    /// Returns the content length of the response, if known.
    #[must_use]
    pub fn content_length(&self) -> Option<u64> {
        self.response.as_ref().and_then(Response::content_length)
    }
}

impl fmt::Display for Download {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.url.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn does_not_infer_architecture_for_bundle_with_extensionless_url() {
        let url = "https://example.com/download/WinDirStat_x86_x64_arm64"
            .parse::<Url>()
            .unwrap();

        assert_eq!(
            Architecture::from_url(url.as_str()),
            Some(Architecture::Arm64)
        );
        assert_eq!(
            Download::architecture_for(&url, "application.msixbundle"),
            None
        );
    }

    #[test]
    fn allows_explicit_architecture_override_for_bundle() {
        let url = "https://example.com/download/application|arm64"
            .parse::<Url>()
            .unwrap();

        assert_eq!(
            Download::architecture_for(&url, "application.msixbundle"),
            Some(Architecture::Arm64)
        );
    }

    #[test]
    fn infers_architecture_for_non_bundle() {
        let url = "https://example.com/download/application-arm64"
            .parse::<Url>()
            .unwrap();

        assert_eq!(
            Download::architecture_for(&url, "application.exe"),
            Some(Architecture::Arm64)
        );
    }
}
