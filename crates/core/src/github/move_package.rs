use std::{fmt::Write, io::ErrorKind};

use color_eyre::eyre::{Context, Result, ensure, eyre};
use cynic::QueryBuilder;
use serde::{Serialize, de::DeserializeOwned};
use url::Url;
use winget_types::{
    Manifest, ManifestType, PackageIdentifier, PackageVersion, VersionManifest,
    installer::InstallerManifest,
    locale::{DefaultLocaleManifest, LocaleManifest, Moniker},
    utils::GenericManifest,
};

use super::{
    GitHubError,
    client::{GitHub, RepositoryData},
    graphql::{
        create_commit::{FileAddition, FileDeletion},
        get_directory_content::GetDirectoryContentVariables,
        get_directory_content_with_text::{
            Blob, BlobObject, GetDirectoryContentWithText, TreeEntry,
        },
        types::PullRequest,
    },
    local::{files, local_manifests_enabled},
    upstream,
    utils::{PackagePath, branch_name},
};
use crate::{github::utils::pull_request::convert_to_crlf, manifests::to_yaml_string};

pub struct PackageMove {
    old_identifier: PackageIdentifier,
    version: PackageVersion,
    title_suffix: String,
    files: Vec<(String, String, String)>,
}

impl PackageMove {
    pub async fn open_pull_requests(
        github: &GitHub,
        old_identifier: &PackageIdentifier,
        new_identifier: &PackageIdentifier,
        version: &PackageVersion,
    ) -> Result<(Option<PullRequest>, Option<PullRequest>), GitHubError> {
        let query = format!(
            "repo:{} is:pull-request is:open in:title {old_identifier} {version} {new_identifier}",
            upstream()
        );
        let response = github.search_pull_requests(&query).await?;
        let data = match (response.data, response.errors) {
            (Some(data), errors) if errors.as_ref().is_none_or(Vec::is_empty) => data,
            (_, errors) => {
                return Err(GitHubError::graphql_errors(
                    eyre!(
                        "Could not check for open move pull requests for {old_identifier} {version}"
                    ),
                    errors,
                ));
            }
        };
        Ok(find_open_move_pull_requests(
            &move_title_suffix(old_identifier, new_identifier, version),
            data.into_pull_requests(),
        ))
    }

    pub async fn prepare(
        github: &GitHub,
        upstream: &RepositoryData,
        old_identifier: &PackageIdentifier,
        new_identifier: &PackageIdentifier,
        version: PackageVersion,
        font: bool,
        moniker: Option<&Moniker>,
    ) -> Result<Self> {
        let source = PackagePath::new(old_identifier, Some(&version), None, font);
        let destination = PackagePath::new(new_identifier, Some(&version), None, font);
        let (source_files, destination_files) = tokio::try_join!(
            directory(github, upstream, &source),
            directory(github, upstream, &destination),
        )?;
        ensure!(
            destination_files.is_none(),
            "Destination {destination} already exists"
        );
        let source_files = source_files.ok_or_else(|| eyre!("Source {source} does not exist"))?;
        let files = prepare_files(
            source_files,
            &source,
            &destination,
            old_identifier,
            new_identifier,
            moniker,
        )?;
        Ok(Self {
            old_identifier: old_identifier.clone(),
            title_suffix: move_title_suffix(old_identifier, new_identifier, &version),
            version,
            files,
        })
    }

    #[must_use]
    pub const fn version(&self) -> &PackageVersion {
        &self.version
    }

    /// Open the addition PR or, once it exists, the corresponding removal PR.
    pub async fn create_pull_request(
        &self,
        github: &GitHub,
        fork: &RepositoryData,
        upstream: &RepositoryData,
        reason: Option<&str>,
        addition_url: Option<&Url>,
    ) -> Result<super::graphql::create_pull_request::PullRequest, GitHubError> {
        let removal = addition_url.is_some();
        let title = move_pull_request_title(&self.title_suffix, removal);
        let branch_name = branch_name(&self.old_identifier, &self.version);
        let branch = github
            .create_branch(&fork.id, &branch_name, upstream.default_branch_oid.clone())
            .await?;
        let additions = if removal {
            Vec::new()
        } else {
            self.files
                .iter()
                .map(|(_, path, text)| FileAddition::new(path, text))
                .collect()
        };
        let deletions = if removal {
            self.files
                .iter()
                .map(|(path, _, _)| FileDeletion::new(path))
                .collect()
        } else {
            Vec::new()
        };
        github
            .commit()
            .branch_id(&branch.id)
            .head_sha(upstream.default_branch_oid.clone())
            .message(&title)
            .additions(additions)
            .deletions(deletions)
            .create()
            .await?;
        let body = move_pull_request_body(reason, addition_url);
        github
            .create_pull_request(
                &upstream.id,
                &fork.id,
                &format!("{}:{branch_name}", fork.owner),
                &upstream.default_branch_name,
                &title,
                &body,
                false,
            )
            .await
    }
}

fn move_title_suffix(
    old_identifier: &PackageIdentifier,
    new_identifier: &PackageIdentifier,
    version: &PackageVersion,
) -> String {
    format!("{old_identifier} {version} to {new_identifier} {version}")
}

fn move_pull_request_title(title_suffix: &str, removal: bool) -> String {
    let action = if removal { "Remove" } else { "Move" };
    format!("{action} {title_suffix}")
}

fn find_open_move_pull_requests(
    title_suffix: &str,
    pull_requests: impl IntoIterator<Item = PullRequest>,
) -> (Option<PullRequest>, Option<PullRequest>) {
    let addition_title = move_pull_request_title(title_suffix, false);
    let removal_title = move_pull_request_title(title_suffix, true);
    let mut addition = None;
    let mut removal = None;

    for pull_request in pull_requests.into_iter().filter(PullRequest::is_open) {
        if addition.is_none() && pull_request.title == addition_title {
            addition = Some(pull_request);
        } else if removal.is_none() && pull_request.title == removal_title {
            removal = Some(pull_request);
        }
    }
    (addition, removal)
}

fn move_pull_request_body(reason: Option<&str>, addition_url: Option<&Url>) -> String {
    let mut body = reason
        .map(str::trim)
        .filter(|reason| !reason.is_empty())
        .map_or_else(String::new, |reason| format!("### {reason}"));
    if let Some(url) = addition_url {
        if !body.is_empty() {
            body.push_str("\n\n");
        }
        let _ = write!(body, "- Corresponding addition PR: `{url}`");
    }
    body
}

// Use the local working tree when selected; otherwise read both sides at the PR's base commit.
async fn directory(
    github: &GitHub,
    upstream: &RepositoryData,
    path: &PackagePath,
) -> Result<Option<Vec<TreeEntry>>, GitHubError> {
    if local_manifests_enabled() {
        return match files(path.as_str()).await {
            Ok(files) => Ok(Some(
                files
                    .into_iter()
                    .map(|file| TreeEntry {
                        name: file.name,
                        object: Some(BlobObject::Blob(Blob {
                            text: Some(file.text),
                        })),
                    })
                    .collect(),
            )),
            Err(GitHubError::LocalRead { source, .. }) if source.kind() == ErrorKind::NotFound => {
                Ok(None)
            }
            Err(error) => Err(error),
        };
    }

    let expression = format!("{}:{path}", upstream.default_branch_oid.as_str());
    let response = github
        .run_graphql_with_retry(&GetDirectoryContentWithText::build(
            GetDirectoryContentVariables::new(
                &crate::github::upstream().owner(),
                &crate::github::upstream().name(),
                &expression,
            ),
        ))
        .await?;
    if response
        .errors
        .as_ref()
        .is_some_and(|errors| !errors.is_empty())
    {
        return Err(GitHubError::graphql_errors(
            eyre!("failed to get {path}"),
            response.errors,
        ));
    }
    let repository = response
        .data
        .and_then(|data| data.repository)
        .ok_or_else(|| {
            GitHubError::graphql_errors(eyre!("failed to get {path}"), response.errors)
        })?;
    repository
        .object
        .map(|object| {
            object
                .into_tree_entries()
                .ok_or_else(|| GitHubError::GraphQL(eyre!("{path} is not a directory")))
        })
        .transpose()
}

fn prepare_files(
    source_files: Vec<TreeEntry>,
    source: &PackagePath,
    destination: &PackagePath,
    old_identifier: &PackageIdentifier,
    new_identifier: &PackageIdentifier,
    moniker: Option<&Moniker>,
) -> Result<Vec<(String, String, String)>> {
    ensure!(!source_files.is_empty(), "Source {source} is empty");
    let mut files = Vec::with_capacity(source_files.len());
    for entry in source_files {
        let text = entry
            .object
            .and_then(BlobObject::into_blob_text)
            .ok_or_else(|| eyre!("Cannot copy {source}/{}: not a text file", entry.name))?;
        let name = entry
            .name
            .replace(old_identifier.as_str(), new_identifier.as_str());
        let content = rewrite_manifest(&text, old_identifier, new_identifier, moniker)
            .wrap_err_with(|| format!("Failed to move {source}/{}", entry.name))?;
        files.push((
            format!("{source}/{}", entry.name),
            format!("{destination}/{name}"),
            content,
        ));
    }
    Ok(files)
}

fn rewrite_manifest(
    text: &str,
    old: &PackageIdentifier,
    new: &PackageIdentifier,
    moniker: Option<&Moniker>,
) -> Result<String> {
    let manifest_type = serde_saphyr::from_str::<GenericManifest>(text)?.r#type;
    match manifest_type {
        ManifestType::Version => reemit_manifest::<VersionManifest>(text, old, |manifest| {
            manifest.package_identifier = new.clone();
        }),
        ManifestType::Installer => reemit_manifest::<InstallerManifest>(text, old, |manifest| {
            manifest.package_identifier = new.clone();
        }),
        ManifestType::DefaultLocale => {
            reemit_manifest::<DefaultLocaleManifest>(text, old, |manifest| {
                manifest.package_identifier = new.clone();
                if manifest.moniker.is_some()
                    && let Some(moniker) = moniker
                {
                    manifest.moniker = Some(moniker.clone());
                }
            })
        }
        ManifestType::Locale => reemit_manifest::<LocaleManifest>(text, old, |manifest| {
            manifest.package_identifier = new.clone();
        }),
    }
}

fn reemit_manifest<M>(
    text: &str,
    old: &PackageIdentifier,
    update: impl FnOnce(&mut M),
) -> Result<String>
where
    M: Manifest + Serialize + DeserializeOwned,
{
    let mut manifest: M = serde_saphyr::from_str(text)?;
    ensure!(
        manifest.package_identifier() == old,
        "Expected package identifier {old}, found {}",
        manifest.package_identifier()
    );
    update(&mut manifest);

    // Preserve the original header, including its schema version, while re-emitting the YAML.
    let mut output = String::new();
    for line in text
        .lines()
        .take_while(|line| line.is_empty() || line.starts_with('#'))
    {
        output.push_str(line);
        output.push('\n');
    }
    output.push_str(&to_yaml_string(&manifest)?);
    Ok(convert_to_crlf(&output).into_owned())
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;

    use super::{
        PackagePath, PullRequest, TreeEntry, Url, find_open_move_pull_requests,
        move_pull_request_body, prepare_files, rewrite_manifest,
    };
    use crate::github::graphql::{
        get_directory_content_with_text::{Blob, BlobObject},
        types::PullRequestState,
    };

    #[test]
    fn finds_each_open_pull_request_for_the_exact_move() {
        let make_pr = |number, title: &str, state| PullRequest {
            title: title.to_owned(),
            url: Url::parse(&format!(
                "https://github.com/example/repository/pull/{number}"
            ))
            .unwrap(),
            state,
            created_at: Timestamp::UNIX_EPOCH,
            viewer_did_author: false,
            author: None,
        };
        let suffix = "Old.Package 1.0 to New.Package 1.0";
        let (addition, removal) = find_open_move_pull_requests(
            suffix,
            [
                make_pr(
                    1,
                    "Move Old.Package 1.0 to New.Package 1.0",
                    PullRequestState::Closed,
                ),
                make_pr(
                    2,
                    "Move Old.Package 1.0 to Other.Package 1.0",
                    PullRequestState::Open,
                ),
                make_pr(3, "Remove Old.Package 1.0", PullRequestState::Open),
                make_pr(
                    4,
                    "Remove Old.Package 1.0 to New.Package 1.0",
                    PullRequestState::Open,
                ),
                make_pr(
                    5,
                    "Move Old.Package 1.0 to New.Package 1.0",
                    PullRequestState::Open,
                ),
            ],
        );
        assert_eq!(addition.unwrap().url.path(), "/example/repository/pull/5");
        assert_eq!(removal.unwrap().url.path(), "/example/repository/pull/4");

        let (addition, removal) = find_open_move_pull_requests(
            suffix,
            [make_pr(
                6,
                "Move Old.Package 1.0 to New.Package 1.0",
                PullRequestState::Open,
            )],
        );
        assert!(addition.is_some());
        assert!(removal.is_none());
    }

    #[test]
    fn formats_addition_and_removal_pull_request_bodies() {
        let url = Url::parse("https://github.com/example/repository/pull/123").unwrap();
        let reason = Some("Use the new identifier");
        let link = "- Corresponding addition PR: `https://github.com/example/repository/pull/123`";

        assert_eq!(move_pull_request_body(None, None), "");
        assert_eq!(
            move_pull_request_body(reason, None),
            "### Use the new identifier"
        );
        assert_eq!(move_pull_request_body(None, Some(&url)), link);
        assert_eq!(move_pull_request_body(Some("  "), Some(&url)), link);
        assert_eq!(
            move_pull_request_body(reason, Some(&url)),
            format!("### Use the new identifier\n\n{link}")
        );
    }

    #[test]
    fn copies_all_manifest_files_and_keeps_original_deletion_paths() {
        let old = "Old.Package".parse().unwrap();
        let new = "New.Package".parse().unwrap();
        let version = "1.0".parse().unwrap();
        for font in [false, true] {
            let source = PackagePath::new(&old, Some(&version), None, font);
            let destination = PackagePath::new(&new, Some(&version), None, font);
            let names = [
                "Old.Package.yaml",
                "Old.Package.installer.yaml",
                "Old.Package.locale.en-US.yaml",
                "Old.Package.locale.fr-FR.yaml",
            ];
            let entries = names
                .iter()
                .map(|name| TreeEntry {
                    name: (*name).to_owned(),
                    object: Some(BlobObject::Blob(Blob {
                        text: Some(fixture(name)),
                    })),
                })
                .collect();
            let files = prepare_files(entries, &source, &destination, &old, &new, None).unwrap();
            assert_eq!(files.len(), names.len());
            for ((deletion, addition, text), name) in files.iter().zip(names) {
                assert_eq!(deletion, &format!("{source}/{name}"));
                assert_eq!(
                    addition,
                    &format!(
                        "{destination}/{}",
                        name.replace("Old.Package", "New.Package")
                    )
                );
                let value: serde_json::Value = serde_saphyr::from_str(text).unwrap();
                assert_eq!(value["PackageIdentifier"], "New.Package");
                assert_eq!(value["PackageVersion"], "1.0");
            }
            assert!(prepare_files(vec![], &source, &destination, &old, &new, None).is_err());
            assert!(
                prepare_files(
                    vec![TreeEntry {
                        name: "unreadable.yaml".to_owned(),
                        object: None
                    }],
                    &source,
                    &destination,
                    &old,
                    &new,
                    None
                )
                .is_err()
            );
        }
    }

    fn fixture(name: &str) -> String {
        let (kind, fields) = if name.contains("installer") {
            (
                "installer",
                "Installers:\n- Architecture: x64\n  InstallerUrl: https://example.com/Old.Package.exe\n  InstallerSha256: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n",
            )
        } else if name.contains("en-US") {
            (
                "defaultLocale",
                "PackageLocale: en-US\nPublisher: Example\nPackageName: Old.Package\nLicense: MIT\nShortDescription: Old.Package description\nDescription: |\n  Old.Package\n  Moniker: example\nMoniker: old\n",
            )
        } else if name.contains("fr-FR") {
            ("locale", "PackageLocale: fr-FR\nDescription: Old.Package\n")
        } else {
            ("version", "DefaultLocale: en-US\n")
        };
        format!(
            "# Created by another tool\nPackageIdentifier: 'Old.Package'\nPackageVersion: '1.0'\n{fields}ManifestType: {kind}\nManifestVersion: 1.9.0\n"
        )
    }

    #[test]
    fn updates_only_identifier_and_existing_moniker_fields() {
        let old = "Old.Package".parse().unwrap();
        let new = "New.Package".parse().unwrap();
        let moniker = "new".parse().unwrap();
        for name in ["version", "installer", "en-US", "fr-FR"] {
            let text = fixture(name);
            for replacement in [None, Some(&moniker)] {
                let output = rewrite_manifest(&text, &old, &new, replacement).unwrap();
                let mut expected: serde_json::Value = serde_saphyr::from_str(&text).unwrap();
                expected["PackageIdentifier"] = "New.Package".into();
                if replacement.is_some() && name == "en-US" {
                    expected["Moniker"] = "new".into();
                }
                let actual: serde_json::Value = serde_saphyr::from_str(&output).unwrap();
                assert_eq!(actual, expected);
                assert!(output.starts_with("# Created by another tool\r\n"));
            }
        }
    }

    #[test]
    fn does_not_add_absent_moniker() {
        let text = fixture("en-US").replace("\nMoniker: old\n", "\n");
        let output = rewrite_manifest(
            &text,
            &"Old.Package".parse().unwrap(),
            &"New.Package".parse().unwrap(),
            Some(&"new".parse().unwrap()),
        )
        .unwrap();
        let actual: serde_json::Value = serde_saphyr::from_str(&output).unwrap();
        assert!(actual.get("Moniker").is_none());
        assert!(
            actual["Description"]
                .as_str()
                .unwrap()
                .contains("Moniker: example")
        );
    }

    #[test]
    fn rejects_invalid_or_mismatched_manifests() {
        let old = "Old.Package".parse().unwrap();
        let new = "New.Package".parse().unwrap();
        for text in [
            "invalid: [".to_owned(),
            "ManifestType: unsupported".to_owned(),
            "ManifestType: version\nPackageIdentifier: Old.Package\n".to_owned(),
            fixture("version").replace("Old.Package", "Wrong.Package"),
        ] {
            assert!(rewrite_manifest(&text, &old, &new, None).is_err());
        }
    }
}
