use std::num::NonZeroU32;

use anstream::println;
use clap::Parser;
use color_eyre::eyre::{Result, bail};
use futures_util::TryFutureExt;
use inquire::{
    Text,
    validator::{MaxLengthValidator, MinLengthValidator},
};
use jiff::tz::TimeZone;
use owo_colors::OwoColorize;
use secrecy::SecretString;
use tokio::try_join;
use winget_types::{PackageIdentifier, PackageVersion};

use crate::{
    commands::utils::RateLimit,
    github::{client::GitHub, upstream},
    i18n::fl,
    prompts::{handle_inquire_error, text::confirm_prompt},
    token::TokenManager,
};

#[derive(Parser)]
#[command(about = fl!("command-remove"), long_about = fl!("command-remove", "long"))]
pub struct RemoveVersion {
    #[arg(value_name = "PACKAGE_IDENTIFIER", help = fl!("arg-package-identifier"))]
    package_identifier: PackageIdentifier,

    #[arg(
        short = 'v',
        long = "version",
        required_unless_present = "all",
        conflicts_with = "all",
        help = fl!("arg-package-version"),
    )]
    package_version: Option<PackageVersion>,

    /// Remove all versions of the package
    #[arg(long, hide = true)]
    all: bool,

    #[arg(long, hide = true, help = fl!("arg-fast"))]
    fast: bool,

    #[arg(short = 'r', long = "reason")]
    deletion_reason: Option<String>,

    #[arg(long, help = fl!("arg-remove-resolves"))]
    resolves: Vec<NonZeroU32>,

    #[arg(short, long)]
    submit: bool,

    #[arg(long, help = fl!("arg-remove-no-warning"))]
    no_warning: bool,

    #[arg(long, env = "OPEN_PR", help = fl!("arg-open-pr"))]
    open_pr: bool,

    /// Look for the package under fonts instead of probing manifests first
    #[arg(long)]
    font: bool,

    #[arg(short, long, env = "GITHUB_TOKEN", hide_env_values = true, help = fl!("arg-token"))]
    token: Option<SecretString>,
}

impl RemoveVersion {
    const MIN_REASON_LENGTH: usize = 4;
    const MAX_REASON_LENGTH: usize = 1000;

    pub async fn run(self) -> Result<()> {
        let token_manager = TokenManager::handle(self.token).await?;

        if !self.no_warning {
            println!("{}", fl!("remove-version-warning").yellow());
        }

        let github = GitHub::new(&token_manager)?;

        let (fork, winget_pkgs, (versions, font)) = try_join!(
            github
                .get_username()
                .and_then(|current_user| github.get_winget_pkgs().owner(current_user).send()),
            github.get_winget_pkgs().send(),
            github.get_versions(&self.package_identifier, self.font.then_some(true))
        )?;

        if let Some(version) = &self.package_version
            && !versions.contains(version)
        {
            bail!(
                "{}",
                fl!(
                    "error-version-not-found",
                    identifier = self.package_identifier.as_str(),
                    version = version.to_string(),
                    upstream = upstream().to_string()
                )
            );
        }

        let latest_version = versions.last().unwrap_or_else(|| unreachable!());
        println!(
            "{}",
            fl!(
                "latest-version",
                identifier = self.package_identifier.as_str(),
                version = latest_version.to_string()
            )
        );

        let requested_versions = self.package_version.as_ref().map_or_else(
            || versions.iter().collect::<Vec<_>>(),
            |version| vec![version],
        );
        let mut versions_to_remove = Vec::with_capacity(requested_versions.len());
        for version in requested_versions {
            let Some(pull_request) = github
                .get_existing_pull_request(&self.package_identifier, version, false)
                .await?
                .filter(|pull_request| pull_request.is_open())
            else {
                versions_to_remove.push(version);
                continue;
            };
            let created_at = pull_request.created_at.to_zoned(TimeZone::system());
            println!(
                "{}",
                fl!(
                    "remove-skip-open-pr",
                    identifier = self.package_identifier.as_str(),
                    version = version.to_string(),
                    date = created_at.date().to_string(),
                    time = created_at.time().to_string()
                )
            );
            println!("{}", pull_request.url.blue());
        }

        if versions_to_remove.is_empty() {
            return Ok(());
        }

        let deletion_reason = match self.deletion_reason {
            Some(reason) => reason,
            None => {
                let message = match self.package_version.as_ref() {
                    Some(version) => fl!(
                        "prompt-removal-reason",
                        identifier = self.package_identifier.as_str(),
                        version = version.to_string()
                    ),
                    None => fl!(
                        "prompt-removal-reason-all",
                        identifier = self.package_identifier.as_str()
                    ),
                };
                Text::new(&message)
                    .with_validator(MinLengthValidator::new(Self::MIN_REASON_LENGTH))
                    .with_validator(MaxLengthValidator::new(Self::MAX_REASON_LENGTH))
                    .prompt()
                    .map_err(handle_inquire_error)?
            }
        };
        let should_remove_manifest = self.submit
            || confirm_prompt(&match self.package_version.as_ref() {
                Some(version) => fl!(
                    "prompt-remove-version",
                    identifier = self.package_identifier.as_str(),
                    version = version.to_string()
                ),
                None => fl!(
                    "prompt-remove-all-versions",
                    identifier = self.package_identifier.as_str(),
                    count = versions_to_remove.len()
                ),
            })?;

        if !should_remove_manifest {
            return Ok(());
        }

        let rate_limit = RateLimit::new(self.fast);
        for version in versions_to_remove {
            rate_limit.wait().await;

            let progress = crate::github::removal_progress(&self.package_identifier, version);
            let pull_request = github
                .remove_version()
                .identifier(&self.package_identifier)
                .version(version)
                .reason(&deletion_reason)
                .fork(&fork)
                .winget_pkgs(&winget_pkgs)
                .font(font)
                .issue_resolves(&self.resolves)
                .send()
                .await?;

            progress.finish_and_clear();
            crate::github::print_pull_request(&pull_request);

            rate_limit.record().await;

            if self.open_pr {
                open::that(pull_request.url().as_str())?;
            }
        }

        Ok(())
    }
}
