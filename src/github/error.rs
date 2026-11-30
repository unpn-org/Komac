use std::{io, path::PathBuf};

use color_eyre::{Report, eyre};
use cynic::http::CynicReqwestError;
use thiserror::Error;
use winget_types::{ManifestType, PackageIdentifier};

use super::{rest::RestError, upstream, utils::PackagePath};
#[cfg(feature = "cli")]
use crate::i18n::fl;

#[derive(Debug, Error)]
pub enum GitHubError {
    #[error("Failed to read local manifest path {}: {source}", path.display())]
    LocalRead { path: PathBuf, source: io::Error },
    #[error(transparent)]
    GraphQL(eyre::Error),
    #[error(transparent)]
    Rest(#[from] RestError),
    #[cfg_attr(feature = "cli", error("{}", fl!(
        "error-package-not-found",
        identifier = .0.as_str(),
        upstream = upstream().to_string()
    )))]
    #[cfg_attr(not(feature = "cli"), error("{0} does not exist in {upstream}", upstream = upstream()))]
    PackageNonExistent(PackageIdentifier),
    #[cfg_attr(feature = "cli", error("{}", fl!(
        "error-manifest-not-found",
        manifest_type = .r#type.to_string(),
        path = .path.as_str()
    )))]
    #[cfg_attr(not(feature = "cli"), error("No {type} manifest was found in {path}"))]
    ManifestNotFound {
        r#type: ManifestType,
        path: PackagePath,
    },
    #[cfg_attr(feature = "cli", error("{}", fl!("error-no-valid-files", path = .path.as_str())))]
    #[cfg_attr(not(feature = "cli"), error("No valid files were found for {path}"))]
    NoValidFiles { path: PackagePath },
    #[error(transparent)]
    Reqwest(#[from] reqwest::Error),
    #[error(transparent)]
    ReqwestMiddleware(#[from] reqwest_middleware::Error),
    #[error(transparent)]
    CynicRequest(#[from] CynicReqwestError),
    #[error(transparent)]
    YamlError(#[from] serde_saphyr::Error),
    #[error(transparent)]
    UrlParseError(#[from] url::ParseError),
}

impl GitHubError {
    pub fn graphql_errors<T, E>(err: eyre::Error, errors: T) -> Self
    where
        T: Into<Option<Vec<E>>>,
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::GraphQL(
            errors
                .into()
                .unwrap_or_default()
                .into_iter()
                .fold(err, Report::wrap_err),
        )
    }
}
