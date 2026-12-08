use color_eyre::eyre::{Report, Result, eyre};
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use komac_core::{
    download::{
        ContentTypeError, Download, DownloadProgress, DownloadStatusError, Downloader, Downloads,
    },
    manifests::Url,
};

use crate::i18n::fl;

pub async fn download(
    downloader: &Downloader,
    urls: impl IntoIterator<Item = Url>,
) -> Result<Downloads> {
    let multi_progress = MultiProgress::new();
    let result = downloader
        .download_with_progress(urls, |download| {
            let bar = multi_progress.add(progress_bar(download));
            move |event| match event {
                DownloadProgress::Bytes(bytes) => bar.inc(bytes),
                DownloadProgress::Finished => bar.finish(),
            }
        })
        .await
        .map_err(localize_error)?;
    multi_progress.clear()?;
    Ok(result)
}

fn progress_bar(download: &Download) -> ProgressBar {
    const KNOWN_LENGTH: &str = "{msg}\n{wide_bar:.magenta/black} {decimal_bytes:.green}/{decimal_total_bytes:.green} {decimal_bytes_per_sec:.red} eta {eta:.blue}";
    const UNKNOWN_LENGTH: &str =
        "{msg}\n{spinner} {decimal_bytes:.green} {decimal_bytes_per_sec:.red} {elapsed:.blue}";

    let bar = match download.content_length() {
        Some(length) => ProgressBar::new(length).with_style(
            ProgressStyle::with_template(KNOWN_LENGTH)
                .expect("valid download progress template")
                .progress_chars("───"),
        ),
        None => ProgressBar::no_length().with_style(
            ProgressStyle::with_template(UNKNOWN_LENGTH).expect("valid download progress template"),
        ),
    };
    bar.with_message(fl!("downloading", file = download.to_string()))
}

fn localize_error(error: Report) -> Report {
    if let Some(error) = error.downcast_ref::<DownloadStatusError>() {
        eyre!(fl!(
            "error-download-failed",
            url = error.url.as_str(),
            status = error.status.to_string()
        ))
    } else if let Some(error) = error.downcast_ref::<ContentTypeError>() {
        let content_types =
            error.format_content_types(|items, last| fl!("list-and", items = items, last = last));
        let [application, font, octet_stream] = error.expected_types();
        eyre!(fl!(
            "error-unexpected-content-type",
            file = error.download().to_string(),
            content_types = content_types,
            application = application,
            font = font,
            octet_stream = octet_stream
        ))
    } else {
        error
    }
}
