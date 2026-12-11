use std::{
    collections::HashMap,
    io::{Read, Seek},
    mem,
    num::NonZeroUsize,
    thread,
};

use color_eyre::Result;
use futures_util::{StreamExt, TryStreamExt, stream};
use tracing::debug;
use winget_types::{installer::InstallerManifest, url::DecodedUrl};

use super::DownloadedFile;
use crate::{
    analysis::{Analyzer, installers::font::FontAnalysis},
    traits::{InstallerManifestExt, fix_relative_paths},
};

#[derive(Default)]
pub struct Downloads(Vec<DownloadedFile>);

impl Downloads {
    /// Creates a new [`Downloads`] from an iterator of [`DownloadedFile`].
    pub fn new<I>(downloads: I) -> Self
    where
        I: IntoIterator<Item = DownloadedFile>,
    {
        Self(downloads.into_iter().collect())
    }

    /// Removes and returns the last downloaded file, if any.
    pub fn pop(&mut self) -> Option<DownloadedFile> {
        self.0.pop()
    }

    pub async fn analyze(
        &mut self,
        manifest: Option<&InstallerManifest>,
    ) -> Result<HashMap<DecodedUrl, Analyzer<'_, impl Read + Seek + use<>>>> {
        stream::iter(self.0.iter_mut().map(
            |DownloadedFile {
                 file,
                 download,
                 sha_256,
                 last_modified,
                 ..
             }| async move {
                let architecture = download.architecture();
                let previous_installer = manifest.and_then(|manifest| {
                    manifest.installer_for_url(download.url().inner(), architecture)
                });
                let nested_installer_files = previous_installer
                    .iter()
                    .flat_map(|installer| &installer.nested_installer_files)
                    .map(|file| file.relative_file_path.to_string())
                    .collect::<Vec<_>>();
                let target_architecture = architecture.or_else(|| {
                    previous_installer
                        .as_ref()
                        .map(|installer| installer.architecture)
                });
                let mut file_analyzer = Analyzer::with_installer_type(
                    file,
                    download.file_name(),
                    FontAnalysis::None,
                    previous_installer
                        .as_ref()
                        .and_then(|installer| installer.r#type),
                    &nested_installer_files,
                    target_architecture,
                )?;
                // An ambiguous archive may have moved its previous payload to a versioned path.
                if let Some(zip) = &mut file_analyzer.zip
                    && let Some(previous) = previous_installer
                    && file_analyzer
                        .installers
                        .iter()
                        .all(|installer| installer.nested_installer_files.is_empty())
                {
                    let nested_files = fix_relative_paths(
                        previous.nested_installer_files,
                        &zip.possible_installer_files,
                    );
                    let paths = nested_files
                        .iter()
                        .map(|file| file.relative_file_path.to_string())
                        .collect::<Vec<_>>();
                    let matched = zip.analyze_files_with_metadata(&paths)?;
                    if !matched.is_empty() {
                        file_analyzer.installers =
                            matched.into_iter().map(|entry| entry.installer).collect();
                    }
                }
                for installer in &mut file_analyzer.installers {
                    if let Some(architecture) = architecture {
                        installer.architecture = architecture;
                    }
                    debug!("{download}: {architecture:?}");
                    installer.url = download.url().inner().clone();
                    installer.sha_256 = sha_256.clone();
                    installer.release_date = *last_modified;
                }
                file_analyzer.file_name = mem::take(&mut download.file_name);
                Ok((mem::take(download.url_mut().inner_mut()), file_analyzer))
            },
        ))
        .buffer_unordered(thread::available_parallelism().map_or(1, NonZeroUsize::get))
        .try_collect::<HashMap<_, _>>()
        .await
    }
}

impl Extend<DownloadedFile> for Downloads {
    fn extend<T: IntoIterator<Item = DownloadedFile>>(&mut self, iter: T) {
        self.0.extend(iter);
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeSet,
        io::{Cursor, Seek, Write},
    };

    use msi::{Column, Insert, Package, PackageType, Value};
    use winget_types::{
        Sha256String,
        installer::{
            Architecture, Installer, InstallerType, NestedInstallerFiles, NestedInstallerType,
        },
    };
    use zip::{ZipWriter, write::SimpleFileOptions};

    use super::*;
    use crate::download::Download;

    fn msi_with_properties(properties: &[(&str, &str)]) -> Result<Package<Cursor<Vec<u8>>>> {
        let mut msi = Package::create(PackageType::Installer, Cursor::new(Vec::new()))?;
        msi.create_table(
            "Property",
            vec![
                Column::build("Property").primary_key().string(72),
                Column::build("Value").string(0),
            ],
        )?;
        msi.insert_rows(
            Insert::into("Property").rows(
                properties
                    .iter()
                    .map(|&(name, value)| vec![Value::from(name), Value::from(value)])
                    .collect(),
            ),
        )?;
        msi.create_table(
            "Directory",
            vec![
                Column::build("Directory").primary_key().string(72),
                Column::build("Directory_Parent").nullable().string(72),
                Column::build("DefaultDir").string(255),
            ],
        )?;
        Ok(msi)
    }

    #[rstest::rstest]
    #[case::x64(Architecture::X64, "x64")]
    #[case::arm64(Architecture::Arm64, "Arm64")]
    #[tokio::test]
    async fn new_msi_does_not_inherit_zip_analysis_hints(
        #[case] architecture: Architecture,
        #[case] msi_architecture: &str,
    ) -> Result<()> {
        let mut msi = Package::create(PackageType::Installer, tempfile::tempfile()?)?;
        msi.summary_info_mut().set_arch(msi_architecture);
        msi.create_table(
            "Property",
            vec![
                Column::build("Property").primary_key().string(72),
                Column::build("Value").string(0),
            ],
        )?;
        msi.create_table(
            "Directory",
            vec![
                Column::build("Directory").primary_key().string(72),
                Column::build("Directory_Parent").nullable().string(72),
                Column::build("DefaultDir").string(255),
            ],
        )?;
        let mut file = msi.into_inner()?;
        file.rewind()?;
        let mut files = Downloads::new([DownloadedFile {
            file,
            download: Download {
                url: format!("https://example.com/v2/app-{architecture}.msi").parse()?,
                file_name: format!("app-{architecture}.msi"),
                response: None,
            },
            sha_256: Sha256String::default(),
            last_modified: None,
        }]);
        let manifest = InstallerManifest {
            r#type: Some(InstallerType::Zip),
            nested_installer_type: Some(NestedInstallerType::Portable),
            nested_installer_files: BTreeSet::from([NestedInstallerFiles {
                relative_file_path: "app.exe".into(),
                portable_command_alias: None,
            }]),
            installers: vec![Installer {
                architecture,
                url: format!("https://example.com/v1/app-{architecture}.zip").parse()?,
                ..Installer::default()
            }],
            ..InstallerManifest::default()
        };

        let results = files.analyze(Some(&manifest)).await?;
        let analyzer = results.values().next().unwrap();
        assert!(analyzer.zip.is_none());
        assert_eq!(analyzer.installers[0].r#type, Some(InstallerType::Msi));
        assert_eq!(analyzer.installers[0].architecture, architecture);
        assert!(analyzer.installers[0].nested_installer_files.is_empty());
        Ok(())
    }

    #[rstest::rstest]
    #[case::manifest_root(false, None, r"redist\GameInputRedist.msi")]
    #[case::installer_entry(true, None, r"redist\GameInputRedist.msi")]
    #[case::architecture_override(false, Some(Architecture::Arm64), r"redist\GameInputRedist.msi")]
    #[case::moved_payload(false, None, r"redist\3.3.214\GameInputRedist.msi")]
    #[tokio::test]
    async fn ambiguous_archive_analyzes_manifest_nested_installer(
        #[case] entry_overrides: bool,
        #[case] architecture_override: Option<Architecture>,
        #[case] previous_path: &str,
    ) -> Result<()> {
        let product_code = "{738E0982-AF6C-478E-B3DD-D03BD2A49C70}";
        let mut msi = msi_with_properties(&[("ProductCode", product_code)])?;
        msi.summary_info_mut().set_arch("x64");
        let msi_bytes = msi.into_inner()?.into_inner();
        let mut file = tempfile::tempfile()?;
        {
            let mut writer = ZipWriter::new(&mut file);
            for path in [
                "native/bin/arm64/GameInputRawInputProxy.exe",
                "native/bin/x64/GameInputRawInputProxy.exe",
                "native/bin/x86/GameInputRawInputProxy.exe",
                "redist/GameInputRedist.msi",
            ] {
                writer.start_file(path, SimpleFileOptions::default())?;
                writer.write_all(if path == "redist/GameInputRedist.msi" {
                    &msi_bytes
                } else {
                    b"helper executable must not be analyzed"
                })?;
            }
            writer.finish()?;
        }
        file.rewind()?;
        let url = "https://globalcdn.nuget.org/packages/microsoft.gameinput.4.0.300.nupkg";
        let mut files = Downloads::new([DownloadedFile {
            file,
            download: Download {
                url: architecture_override
                    .map_or_else(
                        || url.to_owned(),
                        |architecture| format!("{url}|{architecture}"),
                    )
                    .parse()?,
                file_name: "microsoft.gameinput.4.0.300.nupkg".to_owned(),
                response: None,
            },
            sha_256: Sha256String::default(),
            last_modified: None,
        }]);
        let mut manifest = InstallerManifest {
            r#type: Some(InstallerType::Zip),
            nested_installer_type: Some(NestedInstallerType::Wix),
            nested_installer_files: BTreeSet::from([NestedInstallerFiles {
                relative_file_path: previous_path.into(),
                portable_command_alias: None,
            }]),
            installers: vec![Installer {
                architecture: Architecture::X64,
                product_code: Some("{DE514461-35F8-4F95-AAE9-630369B9E844}".to_owned()),
                url: "https://globalcdn.nuget.org/packages/microsoft.gameinput.3.3.214.nupkg"
                    .parse()?,
                ..Installer::default()
            }],
            ..InstallerManifest::default()
        };
        if entry_overrides {
            manifest.installers[0].nested_installer_files = mem::replace(
                &mut manifest.nested_installer_files,
                BTreeSet::from([NestedInstallerFiles {
                    relative_file_path: "native/bin/x86/GameInputRawInputProxy.exe".into(),
                    portable_command_alias: None,
                }]),
            );
        }
        let results = files.analyze(Some(&manifest)).await?;
        let (url, analyzer) = results.into_iter().next().unwrap();
        let expected_architecture = architecture_override.unwrap_or(Architecture::X64);
        assert_eq!(analyzer.installers[0].architecture, expected_architecture);
        assert_eq!(
            analyzer.installers[0].nested_installer_type,
            Some(NestedInstallerType::Msi)
        );
        let candidates = HashMap::from([(
            url.clone(),
            analyzer
                .zip
                .as_ref()
                .unwrap()
                .possible_installer_files
                .clone(),
        )]);

        manifest.update_installers(&analyzer.installers, &candidates);
        manifest.optimize();

        assert_eq!(manifest.installers.len(), 1);
        assert_eq!(manifest.installers[0].architecture, expected_architecture);
        assert_eq!(manifest.installers[0].url, url);
        assert_eq!(
            manifest.nested_installer_type,
            Some(NestedInstallerType::Msi)
        );
        assert_eq!(manifest.product_code.as_deref(), Some(product_code));
        assert_eq!(
            manifest
                .nested_installer_files
                .first()
                .unwrap()
                .relative_file_path,
            "redist\\GameInputRedist.msi"
        );
        Ok(())
    }

    #[tokio::test]
    async fn shared_zip_refreshes_each_nested_installer_display_version() -> Result<()> {
        let payloads = [("setup.msi", "2.0.0.65535"), ("tools.msi", "3.0.0")];
        let mut file = tempfile::tempfile()?;
        {
            let mut writer = ZipWriter::new(&mut file);
            for (path, version) in payloads {
                let msi = msi_with_properties(&[("ProductVersion", version)])?;
                writer.start_file(path, SimpleFileOptions::default())?;
                writer.write_all(&msi.into_inner()?.into_inner())?;
            }
            writer.start_file("helper.exe", SimpleFileOptions::default())?;
            writer.write_all(b"undeclared executable must not be analyzed")?;
            writer.finish()?;
        }
        file.rewind()?;
        let mut files = Downloads::new([DownloadedFile {
            file,
            download: Download {
                url: "https://example.com/v2/app-x86.zip".parse()?,
                file_name: "app-x86.zip".to_owned(),
                response: None,
            },
            sha_256: Sha256String::default(),
            last_modified: None,
        }]);
        let old_url: DecodedUrl = "https://example.com/v1/app-x86.zip".parse()?;
        let mut manifest = InstallerManifest {
            r#type: Some(InstallerType::Zip),
            nested_installer_type: Some(NestedInstallerType::Msi),
            installers: payloads
                .iter()
                .map(|&(path, _)| Installer {
                    architecture: Architecture::X86,
                    url: old_url.clone(),
                    nested_installer_files: BTreeSet::from([NestedInstallerFiles {
                        relative_file_path: path.into(),
                        portable_command_alias: None,
                    }]),
                    apps_and_features_entries: serde_saphyr::from_str("- DisplayVersion: 1.0.0")
                        .unwrap(),
                    ..Installer::default()
                })
                .collect(),
            ..InstallerManifest::default()
        };

        let results = files.analyze(Some(&manifest)).await?;
        let analyzer = results.values().next().unwrap();
        manifest.update_installers(&analyzer.installers, &HashMap::new());
        assert_eq!(manifest.installers.len(), payloads.len());
        for (path, version) in payloads {
            let installer = manifest
                .installers
                .iter()
                .find(|installer| {
                    installer
                        .nested_installer_files
                        .iter()
                        .any(|file| file.relative_file_path == path)
                })
                .unwrap();
            assert_eq!(
                installer
                    .apps_and_features_entries
                    .iter()
                    .next()
                    .unwrap()
                    .display_version()
                    .unwrap()
                    .as_str(),
                version
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn manifest_zip_type_extracts_msix_during_download_analysis() -> Result<()> {
        for (root_type, entry_type, expected) in [
            (Some(InstallerType::Zip), None, InstallerType::Zip),
            (None, Some(InstallerType::Zip), InstallerType::Zip),
            (
                Some(InstallerType::Zip),
                Some(InstallerType::Msix),
                InstallerType::Msix,
            ),
        ] {
            let mut file = tempfile::tempfile()?;
            {
                let mut writer = ZipWriter::new(&mut file);
                for (path, contents) in [
                    ("AppxManifest.xml", br#"<Package>
                        <Identity Name="Test.App" Version="1.0.0.0" Publisher="CN=Test" ProcessorArchitecture="x64" />
                        <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.19041.0" /></Dependencies>
                    </Package>"#.as_slice()),
                    ("AppxSignature.p7x", b"test signature".as_slice()),
                    ("Assets/font.ttf", &[0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
                ] {
                    writer.start_file(path, SimpleFileOptions::default())?;
                    writer.write_all(contents)?;
                }
                writer.finish()?;
            }
            file.rewind()?;
            let mut files = Downloads::new([DownloadedFile {
                file,
                download: Download {
                    url: "https://example.com/app-2.msix".parse()?,
                    file_name: "app-2.msix".to_owned(),
                    response: None,
                },
                sha_256: Sha256String::default(),
                last_modified: None,
            }]);
            let mut manifest = InstallerManifest {
                r#type: root_type,
                installers: vec![Installer {
                    r#type: entry_type,
                    url: "https://example.com/app-1.msix".parse()?,
                    ..Installer::default()
                }],
                ..InstallerManifest::default()
            };
            let results = files.analyze(Some(&manifest)).await?;
            let analyzer = results.values().next().unwrap();
            assert_eq!(analyzer.installers[0].r#type, Some(expected));
            if expected == InstallerType::Zip {
                assert_eq!(
                    analyzer.installers[0].nested_installer_type,
                    Some(NestedInstallerType::Font)
                );
                assert_eq!(
                    analyzer.zip.as_ref().unwrap().possible_installer_files,
                    ["Assets/font.ttf"]
                );
                manifest.update_installers(&analyzer.installers, &HashMap::new());
                assert_eq!(manifest.installers[0].r#type, Some(InstallerType::Zip));
            } else {
                assert!(analyzer.zip.is_none());
            }
        }
        Ok(())
    }
}
