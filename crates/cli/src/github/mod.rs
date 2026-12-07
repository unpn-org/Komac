pub mod rate_limit;

use std::io::Write as _;

use anstream::println;
use color_eyre::eyre::{Report, Result, bail, eyre};
use indicatif::ProgressBar;
use jiff::tz::TimeZone;
pub use komac_core::github::{
    GITHUB_HOST, GitHubError, Repository, client, graphql, move_package, rest, retry, set_upstream,
    upstream, utils,
};
use komac_core::github::{
    graphql::create_pull_request::PullRequest,
    package::{Package, Versioned},
};
use owo_colors::OwoColorize;
use winget_types::{PackageIdentifier, PackageVersion};

use crate::{
    commands::utils::SPINNER_TICK_RATE,
    environment::CI,
    i18n::fl,
    prompts::text::confirm_prompt,
    terminal::{Hyperlinkable, SUPPORTS_HYPERLINKS, success},
};

pub fn print_pull_request(pull_request: &PullRequest) {
    let mut stdout = anstream::stdout();

    let link = format_args!(
        "{repository_name_with_owner}#{number}",
        repository_name_with_owner = pull_request.name_with_owner(),
        number = pull_request.number()
    )
    .hyperlink(pull_request.url())
    .to_string();
    let _ = writeln!(
        stdout,
        "{}",
        fl!(
            "pull-request-created",
            success = success(),
            pull_request = link
        )
    );

    // If the terminal doesn't support hyperlinks, print the pull request's URL on a new line
    if !*SUPPORTS_HYPERLINKS {
        let _ = writeln!(stdout, "{}", pull_request.url());
    }
}

/// Checks for an existing pull request for this package version and returns whether to proceed.
///
/// Interactively, the user is asked whether to proceed. In CI, where prompting isn't possible,
/// a pull request that was closed without being merged doesn't block a new submission, whereas
/// an open or merged pull request results in an error so that the caller doesn't mistake an
/// early exit for a successful submission.
pub fn prompt_existing_pr(package: &Package<'_, '_, Versioned>) -> Result<bool> {
    let Some(pull_request) = package.existing_pr() else {
        return Ok(true);
    };

    let created_at = pull_request.created_at.to_zoned(TimeZone::system());
    println!(
        "{}",
        fl!(
            "pull-request-exists",
            state = pull_request.state.id(),
            identifier = package.identifier().as_str(),
            version = package.version().to_string(),
            date = created_at.date().to_string(),
            time = created_at.time().to_string()
        )
    );
    println!("{}", pull_request.url.blue());

    if *CI {
        if pull_request.state.is_closed() {
            println!("{}", fl!("pull-request-closed-proceeding"));
            return Ok(true);
        }

        bail!(
            "{}",
            fl!(
                "error-pull-request-exists",
                state = pull_request.state.id(),
                identifier = package.identifier().as_str(),
                version = package.version().to_string()
            )
        );
    }

    Ok(confirm_prompt(&fl!("prompt-proceed"))?)
}

pub fn removal_progress(identifier: &PackageIdentifier, version: &PackageVersion) -> ProgressBar {
    let progress = ProgressBar::new_spinner().with_message(fl!(
        "pull-request-creating-removal",
        identifier = identifier.as_str(),
        version = version.to_string()
    ));
    progress.enable_steady_tick(SPINNER_TICK_RATE);
    progress
}

pub fn parse_repository(value: &str) -> Result<Repository, String> {
    value
        .parse()
        .map_err(|error: komac_core::github::RepositoryParseError| {
            fl!("error-invalid-repository", value = error.value())
        })
}

pub fn localize_error(error: Report) -> Report {
    let message = match error.downcast_ref::<GitHubError>() {
        Some(GitHubError::PackageNonExistent(identifier)) => fl!(
            "error-package-not-found",
            identifier = identifier.as_str(),
            upstream = upstream().to_string()
        ),
        Some(GitHubError::ManifestNotFound { r#type, path }) => fl!(
            "error-manifest-not-found",
            manifest_type = r#type.to_string(),
            path = path.as_str()
        ),
        Some(GitHubError::NoValidFiles { path }) => {
            fl!("error-no-valid-files", path = path.as_str())
        }
        _ => return error,
    };
    eyre!(message)
}
