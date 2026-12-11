use std::{
    collections::HashMap,
    fmt::{self, Display},
};

use camino::Utf8PathBuf;
use serde::Serialize;
pub use url::Url;
use winget_types::{
    Manifest, PackageIdentifier, PackageVersion, VersionManifest,
    installer::{Installer, InstallerManifest},
    locale::{DefaultLocaleManifest, LocaleManifest},
    url::{DecodedUrl, ReleaseNotesUrl},
};

use crate::{
    github::{
        client::GitHubValues,
        utils::{
            PackagePath,
            pull_request::{Change, Changes},
        },
    },
    traits::{InstallerManifestExt, LocaleExt},
};

pub mod manifest;
mod url;

pub struct Manifests {
    pub installer: InstallerManifest,
    pub default_locale: DefaultLocaleManifest,
    pub locales: Vec<LocaleManifest>,
    pub version: VersionManifest,
}

impl Manifests {
    /// Returns the package identifier for this package, retrieved from the
    /// version manifest.
    #[must_use]
    #[inline]
    pub fn package_identifier(&self) -> &PackageIdentifier {
        self.version.package_identifier()
    }

    /// Returns the package version for this package, retrieved from the
    /// version manifest.
    #[must_use]
    #[inline]
    pub fn package_version(&self) -> &PackageVersion {
        self.version.package_version()
    }

    #[must_use]
    pub fn create(
        &self,
        identifier: &PackageIdentifier,
        version: &PackageVersion,
        created_with: Option<&str>,
        font: bool,
    ) -> Changes {
        let package_path = PackagePath::new(identifier, Some(version), None, font);

        let mut path_content_map = vec![
            Change::new(
                format!("{package_path}/{identifier}.installer.yaml"),
                &self.installer,
                created_with,
            ),
            Change::new(
                format!(
                    "{package_path}/{identifier}.locale.{}.yaml",
                    self.version.default_locale()
                ),
                &self.default_locale,
                created_with,
            ),
        ];

        for locale_manifest in &self.locales {
            path_content_map.push(Change::new(
                format!(
                    "{package_path}/{identifier}.locale.{}.yaml",
                    locale_manifest.package_locale
                ),
                locale_manifest,
                created_with,
            ));
        }

        path_content_map.push(Change::new(
            format!("{package_path}/{identifier}.yaml"),
            &self.version,
            created_with,
        ));

        Changes::new(path_content_map)
    }

    pub fn update(
        &mut self,
        version: &PackageVersion,
        installers: &[Installer],
        possible_installer_files: &HashMap<DecodedUrl, Vec<Utf8PathBuf>>,
        github_values: &mut Option<GitHubValues>,
        release_notes_url: Option<&ReleaseNotesUrl>,
    ) {
        self.installer.package_version.clone_from(version);
        self.installer
            .update_installers(installers, possible_installer_files);

        self.default_locale
            .update(version, github_values, release_notes_url);

        self.locales.iter_mut().for_each(|locale| {
            locale.update(version, github_values, release_notes_url);
        });

        self.version.update(version);
    }
}

impl Display for Manifests {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} version {}",
            self.package_identifier(),
            self.package_version()
        )
    }
}

pub fn to_yaml_string<T>(value: &T) -> std::result::Result<String, serde_saphyr::ser::Error>
where
    T: Serialize,
{
    serde_saphyr::to_string_with_options(
        value,
        serde_saphyr::ser_options! {
            // Use YAML 1.2 scalar rules so dotted versions stay plain.
            yaml_12: true,
            no_lang_directive: true,
            // Match serde-yaml behavior: only multiline strings should use block scalar styles.
            folded_wrap_chars: usize::MAX,
        },
    )
}

#[cfg(test)]
mod tests {
    use rstest::rstest;
    use serde_json::{Value, json};
    use winget_types::{PackageIdentifier, PackageVersion, installer::PackageDependency};

    use super::to_yaml_string;
    use crate::github::utils::pull_request::Change;

    #[test]
    fn yaml_header_identifies_the_generator_as_komac() {
        let manifest = winget_types::VersionManifest::default();
        let change = Change::new("Example.App.yaml", &manifest, None);
        assert!(change.manifest().starts_with(concat!(
            "# Created by Anthelion using komac v",
            env!("CARGO_PKG_VERSION"),
            "\r\n# yaml-language-server: $schema="
        )));
    }

    #[rstest]
    #[case("7.0.0")]
    #[case("1.2.3.4")]
    #[case("1.0.0-rc.1")]
    #[case("2.0.0+build.5")]
    fn dependency_versions_stay_plain(#[case] version: &str) {
        let dependency = PackageDependency::new_with_min_version(
            "Example.App".parse::<PackageIdentifier>().unwrap(),
            version.parse::<PackageVersion>().unwrap(),
        );
        let manifest = json!({
            "Dependencies": {
                "PackageDependencies": [dependency],
            },
        });

        assert_eq!(
            to_yaml_string(&manifest).unwrap(),
            format!(
                "Dependencies:\n  PackageDependencies:\n  - PackageIdentifier: Example.App\n    MinimumVersion: {version}\n"
            ),
        );
    }

    #[rstest]
    #[case("7")]
    #[case("7.0")]
    #[case("1e3")]
    #[case(".inf")]
    #[case("true")]
    #[case("false")]
    #[case("null")]
    #[case("~")]
    #[case("")]
    fn ambiguous_strings_keep_their_type(#[case] value: &str) {
        let manifest = json!({ "Value": value });
        let yaml = to_yaml_string(&manifest).unwrap();

        assert_eq!(yaml, format!("Value: '{value}'\n"));
        assert_eq!(serde_saphyr::from_str::<Value>(&yaml).unwrap(), manifest);
    }
}
