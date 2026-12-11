use std::{fmt, num::NonZeroUsize};

use camino::Utf8Path;
use color_eyre::Result;
use futures_util::{StreamExt, TryFutureExt, TryStreamExt, stream};
use itertools::Itertools;
use reqwest::{
    Client, Response, StatusCode,
    header::{CONTENT_DISPOSITION, CONTENT_TYPE, GetAll, HeaderMap, HeaderValue, USER_AGENT},
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{AsyncWriteExt, BufWriter};
use winget_types::Sha256String;

use super::{Download, DownloadedFile, Downloads, PreDownload};
use crate::{analysis::installers::msix_family::app_installer::AppInstaller, manifests::Url};

/// Progress reported for a download after its response headers have been received.
pub enum DownloadProgress {
    Bytes(u64),
    Finished,
}

#[derive(Debug, Error)]
#[error("{url} returned {status}")]
pub struct DownloadStatusError {
    pub url: reqwest::Url,
    pub status: StatusCode,
}

pub struct Downloader {
    client: Client,
    concurrent_downloads: NonZeroUsize,
}

impl Downloader {
    const DEFAULT_USER_AGENT: HeaderValue =
        HeaderValue::from_static("Microsoft-Delivery-Optimization/10.1");

    // https://github.com/microsoft/winget-cli/releases/tag/v1.29.380
    const WINGET_USER_AGENT: HeaderValue = HeaderValue::from_static(
        "winget-cli WindowsPackageManager/1.29.380 DesktopAppInstaller/Microsoft.DesktopAppInstaller v1.29.380.0",
    );

    const APPLICATION: &'static str = "application";

    const FONT: &'static str = "font/";

    const OCTET_STREAM: &'static str = "octet-stream";

    /// Creates a downloader with the specified maximum number of concurrent downloads.
    pub fn new_with_concurrent(concurrent_downloads: NonZeroUsize) -> reqwest::Result<Self> {
        Ok(Self {
            client: Client::builder()
                .default_headers(Self::headers())
                .referer(false)
                .build()?,
            concurrent_downloads,
        })
    }

    /// Downloads the files at the given URLs to temporary files.
    ///
    /// A file is deleted when its [`DownloadedFile`] is dropped.
    pub async fn download<I>(&self, downloads: I) -> Result<Downloads>
    where
        I: IntoIterator<Item = Url>,
    {
        self.download_with_progress(downloads, |_| |_| {}).await
    }

    /// Downloads the files and creates a separate progress callback for each response.
    pub async fn download_with_progress<I, P>(
        &self,
        downloads: I,
        start_progress: impl Fn(&Download) -> P,
    ) -> Result<Downloads>
    where
        I: IntoIterator<Item = Url>,
        P: FnMut(DownloadProgress),
    {
        stream::iter(downloads.into_iter().unique())
            .map(|url| {
                self.pre_fetch(&self.client, url).and_then(|download| {
                    let progress = start_progress(&download);
                    Self::fetch(download, progress)
                })
            })
            .buffer_unordered(self.concurrent_downloads.get())
            .try_collect()
            .await
    }

    /// Returns a [`HeaderMap`] of the default headers komac uses.
    ///
    /// * `user-agent`: `Microsoft-Delivery-Optimization/10.1`
    /// * `Sec-GPC`: `1`
    fn headers() -> HeaderMap {
        const SEC_GPC: &str = "Sec-GPC";

        let mut headers = HeaderMap::new();
        headers.insert(USER_AGENT, Self::DEFAULT_USER_AGENT);
        headers.insert(SEC_GPC, HeaderValue::from(1));
        headers
    }

    #[expect(
        clippy::result_large_err,
        reason = "The error retains download metadata for diagnostics"
    )]
    fn check_content_types(
        download: &PreDownload,
        content_types: GetAll<HeaderValue>,
    ) -> Result<(), ContentTypeError> {
        if content_types.iter().next().is_none() {
            // Don't reject if no content type is provided
            return Ok(());
        }

        if content_types.iter().all(|content_type| {
            !content_type
                .as_bytes()
                .ends_with(Self::OCTET_STREAM.as_bytes())
                && !content_type
                    .as_bytes()
                    .starts_with(Self::APPLICATION.as_bytes())
                && !content_type.as_bytes().starts_with(Self::FONT.as_bytes())
        }) {
            return Err(ContentTypeError::new(download.clone(), content_types));
        }

        Ok(())
    }

    async fn request_installer(
        client: &Client,
        mut download: PreDownload,
        user_agent: &HeaderValue,
    ) -> Result<(PreDownload, Response)> {
        let response = download.send(client, user_agent).await?;

        if let Err(error) = response.error_for_status_ref() {
            return Err(DownloadStatusError {
                url: error.url().unwrap().clone(),
                status: error.status().unwrap(),
            }
            .into());
        }

        Self::check_content_types(&download, response.headers().get_all(CONTENT_TYPE))?;
        Ok((download, response))
    }

    async fn pre_fetch(&self, client: &Client, url: Url) -> Result<Download> {
        let mut pre_download: PreDownload = url.into();

        pre_download.convert_to_github_versioned().await?;

        pre_download.upgrade_to_https(client).await;

        loop {
            let (resolved_download, res) = match Self::request_installer(
                client,
                pre_download.clone(),
                &Self::DEFAULT_USER_AGENT,
            )
            .await
            {
                Ok(response) => response,
                Err(_) => {
                    Self::request_installer(client, pre_download, &Self::WINGET_USER_AGENT).await?
                }
            };
            pre_download = resolved_download;

            let file_name = pre_download
                .file_name(res.url(), res.headers().get(CONTENT_DISPOSITION))
                .into_owned();

            let file_extension = Utf8Path::new(&file_name).extension();

            if file_extension
                .is_some_and(|extension| extension.eq_ignore_ascii_case("appinstaller"))
            {
                *pre_download.url_mut() =
                    AppInstaller::fetch_main_url(res).await?.as_str().parse()?;
                continue;
            }

            return Ok(Download::new(pre_download.into_url(), file_name, res));
        }
    }

    async fn fetch(
        mut download: Download,
        mut progress: impl FnMut(DownloadProgress),
    ) -> Result<DownloadedFile> {
        let last_modified = download.last_modified();

        // Create a temporary file
        let temp_file = tempfile::tempfile()?;
        let file = tokio::fs::File::from_std(temp_file.try_clone()?);
        let mut buf_writer = BufWriter::new(file);

        let mut stream = download.response.take().unwrap().bytes_stream();

        let mut hasher = Sha256::new();

        // Download the chunks asynchronously
        while let Some(chunk) = stream.next().await.transpose()? {
            progress(DownloadProgress::Bytes(chunk.len() as u64));
            hasher.update(&chunk);
            buf_writer.write_all(&chunk).await?;
        }

        buf_writer.shutdown().await?;

        let sha_256 = hasher.finalize();
        progress(DownloadProgress::Finished);

        Ok(DownloadedFile {
            download,
            file: temp_file,
            sha_256: Sha256String::from_digest(&sha_256),
            last_modified,
        })
    }
}

#[derive(Debug, Error)]
pub struct ContentTypeError {
    download: PreDownload,
    content_types: Vec<HeaderValue>,
}

impl ContentTypeError {
    pub fn new<D, I, C>(download: D, content_types: I) -> Self
    where
        D: Into<PreDownload>,
        I: IntoIterator<Item = C>,
        C: Into<HeaderValue>,
    {
        Self {
            download: download.into(),
            content_types: content_types.into_iter().map(C::into).collect(),
        }
    }
}

impl ContentTypeError {
    #[must_use]
    pub fn download(&self) -> &PreDownload {
        &self.download
    }

    #[must_use]
    pub const fn expected_types(&self) -> [&'static str; 3] {
        [
            Downloader::APPLICATION,
            Downloader::FONT,
            Downloader::OCTET_STREAM,
        ]
    }

    pub fn format_content_types(&self, join_last: impl FnOnce(String, String) -> String) -> String {
        let mut content_types = self
            .content_types
            .iter()
            .flat_map(HeaderValue::to_str)
            .map(|content_type| format!("{content_type:?}"))
            .collect::<Vec<_>>();
        match content_types.pop() {
            Some(last) if !content_types.is_empty() => join_last(content_types.join(", "), last),
            last => last.unwrap_or_default(),
        }
    }
}

impl fmt::Display for ContentTypeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let content_types = self.format_content_types(|items, last| format!("{items} and {last}"));
        let [application, font, octet_stream] = self.expected_types();
        write!(
            f,
            "The content type for {} was {content_types} but an {application}, {font}, or {octet_stream} content type was expected",
            self.download
        )
    }
}

#[cfg(test)]
mod tests {
    use reqwest::header::HeaderValue;
    use rstest::rstest;

    use super::{ContentTypeError, PreDownload};

    #[rstest]
    #[case(&["text/html"], r#""text/html""#)]
    #[case(&["text/html", "text/plain"], r#""text/html" and "text/plain""#)]
    #[case(
        &["text/html", "text/plain", "image/png"],
        r#""text/html", "text/plain" and "image/png""#
    )]
    fn content_type_list(#[case] content_types: &[&'static str], #[case] expected: &str) {
        let download = PreDownload::new("https://example.com/setup.exe".parse().unwrap());
        let error = ContentTypeError::new(
            download,
            content_types.iter().copied().map(HeaderValue::from_static),
        );

        let message = error.to_string();
        assert!(
            message.contains(&format!(" was {expected} but ")),
            "{message}"
        );
    }
}
