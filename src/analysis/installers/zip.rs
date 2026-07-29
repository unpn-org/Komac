#[cfg(feature = "cli")]
use std::mem;
use std::{
    collections::BTreeSet,
    io,
    io::{Read, Seek, SeekFrom},
};

use camino::{Utf8Path, Utf8PathBuf};
use color_eyre::eyre::Result;
#[cfg(feature = "cli")]
use inquire::{CustomType, MultiSelect, min_length};
use regex::Regex;
use thiserror::Error;
use tracing::debug;
#[cfg(feature = "cli")]
use winget_types::installer::PortableCommandAlias;
use winget_types::installer::{Installer, InstallerType, NestedInstallerFiles};
use zip::ZipArchive;

use super::{super::Analyzer, font::FontAnalysis};
#[cfg(feature = "cli")]
use crate::{i18n::fl, prompts::handle_inquire_error};
use crate::analysis::extensions::FileExtension;

const IGNORABLE_FOLDERS: [&str; 2] = ["__MACOSX", "resources"];

#[derive(Debug, Error)]
#[error("{path} is not a valid nested installer file")]
struct InvalidNestedInstallerError {
    path: Utf8PathBuf,
    #[source]
    source: Box<dyn std::error::Error + Send + Sync>,
}

enum NestedFileMatch {
    Contains(String),
    Glob(Regex),
}

impl NestedFileMatch {
    fn new(pattern: &str) -> Result<Self> {
        if pattern.contains(['*', '?', '[']) {
            Ok(Self::Glob(Regex::new(&glob_to_regex(pattern))?))
        } else {
            Ok(Self::Contains(pattern.to_ascii_lowercase()))
        }
    }

    fn matches(&self, path: &Utf8Path) -> bool {
        match self {
            Self::Contains(pattern) => path.as_str().to_ascii_lowercase().contains(pattern),
            Self::Glob(pattern) => {
                let path = path.as_str().to_ascii_lowercase();
                let file_name = Utf8Path::new(&path).file_name().unwrap_or(path.as_str());

                pattern.is_match(&path) || pattern.is_match(file_name)
            }
        }
    }
}

fn glob_to_regex(pattern: &str) -> String {
    let pattern = pattern.replace('\\', "/").to_ascii_lowercase();
    let mut regex = String::from("^");
    let mut chars = pattern.chars().peekable();

    while let Some(character) = chars.next() {
        match character {
            '*' => {
                if chars.next_if_eq(&'*').is_some() {
                    regex.push_str(".*");
                } else {
                    regex.push_str("[^/]*");
                }
            }
            '?' => regex.push_str("[^/]"),
            '[' => {
                regex.push('[');
                if chars.next_if_eq(&'!').is_some() {
                    regex.push('^');
                } else if chars.next_if_eq(&'^').is_some() {
                    regex.push('\\');
                    regex.push('^');
                }

                for character in chars.by_ref() {
                    if character == ']' {
                        regex.push(']');
                        break;
                    }
                    if character == '\\' {
                        regex.push('/');
                    } else {
                        regex.push(character);
                    }
                }
            }
            _ => regex.push_str(&regex::escape(&character.to_string())),
        }
    }

    regex.push('$');
    regex
}

pub struct Zip<R: Read + Seek> {
    archive: ZipArchive<R>,
    font_analysis: FontAnalysis,
    pub possible_installer_files: Vec<Utf8PathBuf>,
    pub installers: Vec<Installer>,
}

#[derive(Clone)]
pub struct MatchedInstaller {
    pub installer: Installer,
    #[allow(dead_code)]
    pub file_version: Option<String>,
    #[allow(dead_code)]
    pub product_version: Option<String>,
    #[allow(dead_code)]
    pub font_version: Option<String>,
}

impl<R: Read + Seek> Zip<R> {
    pub(crate) fn new(reader: R, font_analysis: FontAnalysis) -> Result<Self> {
        let mut zip = ZipArchive::new(reader)?;

        let possible_installer_files = zip
            .file_names()
            .flatten()
            .filter(|file_name| {
                FileExtension::from_path(Utf8Path::new(file_name))
                    .is_ok_and(FileExtension::is_valid_nested_installer)
            })
            .filter(|file_name| {
                // Ignore folders that the main executable is unlikely to be in
                Utf8Path::new(file_name).components().all(|component| {
                    IGNORABLE_FOLDERS
                        .iter()
                        .all(|folder| !component.as_str().eq_ignore_ascii_case(folder))
                })
            })
            .map(|name| Utf8PathBuf::from(&name))
            .collect::<Vec<_>>();

        debug!(?possible_installer_files);

        // If there's only one valid file in the zip, extract and analyze it
        let installers = if let [chosen_file_name] = possible_installer_files.as_slice() {
            let nested_installer_files = BTreeSet::from([NestedInstallerFiles {
                relative_file_path: chosen_file_name.as_str().into(),
                portable_command_alias: None,
            }]);
            let file_installers =
                Self::analyze_nested_file_in_archive(&mut zip, chosen_file_name, font_analysis)?;

            file_installers
                .into_iter()
                .map(|installer| Installer {
                    r#type: Some(InstallerType::Zip),
                    nested_installer_type: installer
                        .r#type
                        .and_then(|installer_type| installer_type.try_into().ok()),
                    nested_installer_files: nested_installer_files.clone(),
                    ..installer
                })
                .collect()
        } else {
            vec![Installer {
                r#type: Some(InstallerType::Zip),
                ..Installer::default()
            }]
        };

        Ok(Self {
            archive: zip,
            font_analysis,
            possible_installer_files,
            installers,
        })
    }

    #[cfg(feature = "cli")]
    pub fn prompt(&mut self) -> Result<()> {
        if !self.possible_installer_files.is_empty() {
            let chosen = MultiSelect::new(
                &fl!("prompt-nested-files"),
                mem::take(&mut self.possible_installer_files),
            )
            .with_validator(min_length!(1))
            .prompt()
            .map_err(handle_inquire_error)?;
            let mut chosen_paths = chosen.iter();
            let first_file_installers = Self::analyze_nested_file_in_archive(
                &mut self.archive,
                chosen_paths.next().unwrap(),
                self.font_analysis,
            )?;
            for path in chosen_paths {
                Self::analyze_nested_file_in_archive(&mut self.archive, path, self.font_analysis)?;
            }
            let first_file_is_portable = first_file_installers
                .first()
                .is_some_and(|installer| installer.r#type == Some(InstallerType::Portable));
            let nested_installer_files = chosen
                .into_iter()
                .map(|path| {
                    Ok(NestedInstallerFiles {
                        portable_command_alias: if first_file_is_portable {
                            CustomType::<PortableCommandAlias>::new(&fl!(
                                "prompt-nested-portable-command-alias",
                                path = path.as_str()
                            ))
                            .prompt_skippable()
                            .map_err(handle_inquire_error)?
                        } else {
                            None
                        },
                        relative_file_path: path.as_str().into(),
                    })
                })
                .collect::<Result<BTreeSet<_>>>()?;
            self.installers = first_file_installers
                .into_iter()
                .map(|installer| Installer {
                    r#type: Some(InstallerType::Zip),
                    nested_installer_type: installer
                        .r#type
                        .and_then(|installer_type| installer_type.try_into().ok()),
                    nested_installer_files: nested_installer_files.clone(),
                    ..installer
                })
                .collect();
        }
        Ok(())
    }

    /// Select every nested installer candidate without prompting.
    pub fn select_all(&mut self) -> Result<()> {
        let chosen = self.possible_installer_files.clone();
        let Some((first_path, remaining_paths)) = chosen.split_first() else {
            return Ok(());
        };
        let first_file_installers = Self::analyze_nested_file_in_archive(
            &mut self.archive,
            first_path,
            self.font_analysis,
        )?;
        for path in remaining_paths {
            Self::analyze_nested_file_in_archive(&mut self.archive, path, self.font_analysis)?;
        }
        let nested_installer_files = chosen
            .into_iter()
            .map(|path| NestedInstallerFiles {
                portable_command_alias: None,
                relative_file_path: path.as_str().into(),
            })
            .collect::<BTreeSet<_>>();
        self.installers = first_file_installers
            .into_iter()
            .map(|installer| Installer {
                r#type: Some(InstallerType::Zip),
                nested_installer_type: installer
                    .r#type
                    .and_then(|installer_type| installer_type.try_into().ok()),
                nested_installer_files: nested_installer_files.clone(),
                ..installer
            })
            .collect();
        Ok(())
    }

    #[allow(dead_code)]
    pub fn analyze_matches(&mut self, matches: &[String]) -> Result<Vec<Installer>> {
        Ok(self
            .analyze_matches_with_metadata(matches)?
            .into_iter()
            .map(|analysis| analysis.installer)
            .collect())
    }

    pub fn analyze_matches_with_metadata(
        &mut self,
        matches: &[String],
    ) -> Result<Vec<MatchedInstaller>> {
        let matches = matches
            .iter()
            .map(|pattern| NestedFileMatch::new(pattern))
            .collect::<Result<Vec<_>>>()?;

        self.analyze_selected_files_with_metadata(|path| {
            matches.iter().any(|file_match| file_match.matches(path))
        })
    }

    /// Analyze the manifest's declared paths as literal Windows paths, not match patterns.
    pub fn analyze_files_with_metadata(
        &mut self,
        files: &[String],
    ) -> Result<Vec<MatchedInstaller>> {
        if files.is_empty() {
            return Ok(Vec::new());
        }
        let files = files
            .iter()
            .map(|path| winget_types::Path::new(path).normalize())
            .collect::<Vec<_>>();

        self.analyze_selected_files_with_metadata(|path| {
            let path = winget_types::Path::new(path.as_str()).normalize();
            files
                .iter()
                .any(|file| file.as_str().eq_ignore_ascii_case(path.as_str()))
        })
    }

    fn analyze_selected_files_with_metadata(
        &mut self,
        matches: impl Fn(&Utf8Path) -> bool,
    ) -> Result<Vec<MatchedInstaller>> {
        let installers = self
            .possible_installer_files
            .iter()
            .filter(|path| matches(path))
            .map(|path| {
                let mut nested_file = self.archive.by_name(path.as_str())?;
                let mut temp_file = tempfile::tempfile()?;
                io::copy(&mut nested_file, &mut temp_file)?;
                temp_file.seek(SeekFrom::Start(0))?;

                let nested_analyzer =
                    Analyzer::new(&mut temp_file, path.as_str(), self.font_analysis).map_err(
                        |source| InvalidNestedInstallerError {
                            path: path.clone(),
                            source: source.into(),
                        },
                    )?;
                let nested_installer_files = BTreeSet::from([NestedInstallerFiles {
                    relative_file_path: path.as_str().into(),
                    portable_command_alias: None,
                }]);
                let file_version = nested_analyzer.file_version;
                let product_version = nested_analyzer.product_version;
                let font_version = nested_analyzer.font_version;

                Ok(nested_analyzer
                    .installers
                    .into_iter()
                    .map(move |installer| Installer {
                        r#type: Some(InstallerType::Zip),
                        nested_installer_type: installer
                            .r#type
                            .and_then(|installer_type| installer_type.try_into().ok()),
                        nested_installer_files: nested_installer_files.clone(),
                        ..installer
                    })
                    .map(move |installer| MatchedInstaller {
                        installer,
                        file_version: file_version.clone(),
                        product_version: product_version.clone(),
                        font_version: font_version.clone(),
                    }))
            })
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();

        Ok(installers)
    }

    fn analyze_nested_file_in_archive(
        archive: &mut ZipArchive<R>,
        path: &Utf8Path,
        font_analysis: FontAnalysis,
    ) -> Result<Vec<Installer>> {
        let mut chosen_file = archive.by_name(path.as_str())?;
        let mut temp_file = tempfile::tempfile()?;
        io::copy(&mut chosen_file, &mut temp_file)?;
        temp_file.seek(SeekFrom::Start(0))?;
        let analyzer = Analyzer::new(
            &mut temp_file,
            path.file_name().unwrap_or(path.as_str()),
            font_analysis,
        )
        .map_err(|source| InvalidNestedInstallerError {
            path: path.to_owned(),
            source: source.into(),
        })?;
        Ok(analyzer.installers)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use color_eyre::eyre::Result;
    use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

    use super::*;

    const EMPTY_TTF: [u8; 12] = [0x00, 0x01, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];

    fn zip_with_files(files: &[(&str, &[u8])]) -> Result<Vec<u8>> {
        let mut buffer = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut buffer);
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored);

            for (path, contents) in files {
                writer.start_file(path, options)?;
                writer.write_all(contents)?;
            }

            writer.finish()?;
        }

        Ok(buffer.into_inner())
    }

    #[rstest::rstest]
    #[case("package.nupkg")]
    #[case("package.NUPKG")]
    #[case("package.dat")]
    #[case("package")]
    #[case("package.zip")]
    fn analyzes_zip_contents_regardless_of_archive_extension(
        #[case] file_name: &str,
    ) -> Result<()> {
        let mut reader = Cursor::new(zip_with_files(&[("nested/font.ttf", &EMPTY_TTF)])?);
        let analyzer = Analyzer::new(&mut reader, file_name, FontAnalysis::None)?;

        assert!(analyzer.zip.is_some());
        let installer = &analyzer.installers[0];
        assert_eq!(installer.r#type, Some(InstallerType::Zip));
        assert_eq!(
            installer.nested_installer_type,
            Some(winget_types::installer::NestedInstallerType::Font)
        );
        assert_eq!(
            installer
                .nested_installer_files
                .first()
                .unwrap()
                .relative_file_path,
            "nested/font.ttf"
        );
        Ok(())
    }

    #[test]
    fn unknown_extension_rejects_non_zip_contents() {
        for contents in [b"not a zip".as_slice(), b"PK\x03\x04", b""] {
            let mut reader = Cursor::new(contents);
            assert!(Analyzer::new(&mut reader, "package.nupkg", FontAnalysis::None).is_err());
        }
    }

    #[test]
    fn nupkg_extracts_nested_msi() -> Result<()> {
        use msi::{Column, Insert, Package, PackageType, Value};
        use winget_types::installer::{Architecture, NestedInstallerType};

        let mut msi = Package::create(PackageType::Installer, Cursor::new(Vec::new()))?;
        msi.summary_info_mut().set_arch("x64");
        msi.create_table(
            "Property",
            vec![
                Column::build("Property").primary_key().string(72),
                Column::build("Value").string(0),
            ],
        )?;
        let product_code = "{45B61AD4-7D73-48B9-B9B4-724C9F0828E6}";
        msi.insert_rows(
            Insert::into("Property")
                .row(vec![Value::from("ProductCode"), Value::from(product_code)]),
        )?;
        msi.create_table(
            "Directory",
            vec![
                Column::build("Directory").primary_key().string(72),
                Column::build("Directory_Parent").nullable().string(72),
                Column::build("DefaultDir").string(255),
            ],
        )?;
        let msi_bytes = msi.into_inner()?.into_inner();
        let mut reader = Cursor::new(zip_with_files(&[(
            "redist/GameInputRedist.msi",
            &msi_bytes,
        )])?);

        let analyzer = Analyzer::new(&mut reader, "gameinput.nupkg", FontAnalysis::None)?;
        let installer = &analyzer.installers[0];
        assert_eq!(installer.r#type, Some(InstallerType::Zip));
        assert_eq!(
            installer.nested_installer_type,
            Some(NestedInstallerType::Msi)
        );
        assert_eq!(installer.architecture, Architecture::X64);
        assert_eq!(installer.product_code.as_deref(), Some(product_code));
        assert_eq!(
            installer
                .nested_installer_files
                .first()
                .unwrap()
                .relative_file_path,
            "redist/GameInputRedist.msi"
        );
        Ok(())
    }

    #[test]
    fn nupkg_extracts_nested_appx_and_preserves_standalone_appx_analysis() -> Result<()> {
        use winget_types::{
            Sha256String,
            installer::{Capability, NestedInstallerType, RestrictedCapability},
        };

        let appx = zip_with_files(&[
            ("AppxManifest.xml", br#"<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
                    xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10"
                    xmlns:uap4="http://schemas.microsoft.com/appx/manifest/uap/windows10/4"
                    xmlns:restricted="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities">
                <Identity Name="Microsoft.NET.Native.Framework.2.2" Version="2.2.29512.0"
                    Publisher="CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
                    ProcessorArchitecture="x64" />
                <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.10049.0" /></Dependencies>
                <Capabilities>
                    <Capability Name="internetClient" />
                    <restricted:Capability Name="runFullTrust" />
                    <restricted:Capability Name="isolatedWin32-promptForAccess" />
                    <uap:Capability Name="sharedUserCertificates" />
                    <uap4:Capability Name="offlineMapsManagement" />
                    <DeviceCapability Name="microphone" />
                    <DeviceCapability Name="bluetooth.rfcomm">
                        <Device Id="any"><Function Type="name:serialPort" /></Device>
                    </DeviceCapability>
                </Capabilities>
            </Package>"#),
            ("AppxSignature.p7x", b"test signature"),
        ])?;
        for file_name in ["framework.appx", "framework.msix"] {
            let mut reader = Cursor::new(&appx);
            let analyzer = Analyzer::new(&mut reader, file_name, FontAnalysis::None)?;
            let installer = &analyzer.installers[0];
            assert!(analyzer.zip.is_none());
            assert_eq!(installer.r#type, Some(InstallerType::Appx));
            assert_eq!(
                installer.capabilities,
                [
                    Capability::BluetoothRfcomm,
                    Capability::InternetClient,
                    Capability::Microphone,
                    Capability::OfflineMapsManagement,
                ]
                .into(),
            );
            assert_eq!(
                installer.restricted_capabilities,
                [
                    RestrictedCapability::IsolatedWin32PromptForAccess,
                    RestrictedCapability::RunFullTrust,
                    RestrictedCapability::SharedUserCertificates,
                ]
                .into(),
            );
        }

        let nested_path = "tools/SharedLibrary/ret/Native/framework.appx";
        let mut reader = Cursor::new(zip_with_files(&[(nested_path, &appx)])?);
        let mut analyzer = Analyzer::new(&mut reader, "framework.nupkg", FontAnalysis::None)?;
        let installer = &analyzer.installers[0];
        assert_eq!(installer.r#type, Some(InstallerType::Zip));
        assert_eq!(
            installer.nested_installer_type,
            Some(NestedInstallerType::Appx)
        );
        assert_eq!(
            installer.package_family_name.as_ref().unwrap().to_string(),
            "Microsoft.NET.Native.Framework.2.2_8wekyb3d8bbwe"
        );
        assert_eq!(
            installer.signature_sha_256,
            Some(Sha256String::hash_from_reader(
                b"test signature".as_slice()
            )?)
        );
        assert_eq!(
            installer
                .nested_installer_files
                .first()
                .unwrap()
                .relative_file_path,
            nested_path
        );
        let matched = analyzer
            .zip
            .as_mut()
            .unwrap()
            .analyze_matches(&["*.appx".to_owned()])?;
        assert_eq!(matched.len(), 1);
        assert_eq!(
            matched[0].nested_installer_type,
            Some(NestedInstallerType::Appx)
        );
        Ok(())
    }

    #[test]
    fn manifest_paths_are_literal_case_insensitive_windows_paths() -> Result<()> {
        let zip_bytes = zip_with_files(&[
            ("nested/font[1].ttf", &EMPTY_TTF),
            ("nested/font1.ttf", b"must not match as a glob"),
            ("other/font[1].ttf", b"must not match by filename alone"),
        ])?;
        let mut zip = Zip::new(Cursor::new(zip_bytes), FontAnalysis::None)?;

        let matched = zip.analyze_files_with_metadata(&["NESTED\\FONT[1].TTF".to_owned()])?;

        assert_eq!(matched.len(), 1);
        assert_eq!(
            matched[0]
                .installer
                .nested_installer_files
                .first()
                .unwrap()
                .relative_file_path,
            "nested/font[1].ttf"
        );
        assert!(
            zip.analyze_files_with_metadata(&["missing.ttf".to_owned()])?
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn selected_nested_files_reject_invalid_file_with_valid_extension() -> Result<()> {
        let zip_bytes = zip_with_files(&[("valid.ttf", &EMPTY_TTF), ("invalid.ttf", b"nope")])?;
        let mut zip = Zip::new(Cursor::new(zip_bytes), FontAnalysis::Full)?;
        let selected_files = [
            Utf8PathBuf::from("valid.ttf"),
            Utf8PathBuf::from("invalid.ttf"),
        ];

        let error = selected_files
            .iter()
            .map(|path| {
                Zip::analyze_nested_file_in_archive(&mut zip.archive, path, FontAnalysis::Full)
            })
            .collect::<Result<Vec<_>>>()
            .unwrap_err();

        assert_eq!(
            error.to_string(),
            "invalid.ttf is not a valid nested installer file"
        );
        Ok(())
    }

    #[test]
    fn selected_nested_file_accepts_valid_file() -> Result<()> {
        let zip_bytes = zip_with_files(&[
            ("valid.ttf", &EMPTY_TTF),
            ("ignored.txt", b"not an installer"),
        ])?;
        let mut zip = Zip::new(Cursor::new(zip_bytes), FontAnalysis::Full)?;
        let selected_file = Utf8PathBuf::from("valid.ttf");

        let installers = Zip::analyze_nested_file_in_archive(
            &mut zip.archive,
            &selected_file,
            FontAnalysis::Full,
        )?;

        assert_eq!(installers[0].r#type, Some(InstallerType::Font));
        Ok(())
    }

    #[test]
    fn select_all_uses_every_nested_installer_file() -> Result<()> {
        let zip_bytes = zip_with_files(&[
            ("first.ttf", &EMPTY_TTF),
            ("nested/second.TTF", &EMPTY_TTF),
            ("ignored.txt", b"not an installer"),
        ])?;
        let mut zip = Zip::new(Cursor::new(zip_bytes), FontAnalysis::Full)?;

        zip.select_all()?;

        let paths = zip.installers[0]
            .nested_installer_files
            .iter()
            .map(|file| file.relative_file_path.as_str())
            .collect::<Vec<_>>();
        assert_eq!(paths, ["first.ttf", "nested/second.TTF"]);
        assert_eq!(
            zip.installers[0].nested_installer_type,
            Some(winget_types::installer::NestedInstallerType::Font)
        );
        Ok(())
    }

    #[test]
    fn select_all_rejects_invalid_nested_installer_file() -> Result<()> {
        let zip_bytes = zip_with_files(&[("valid.ttf", &EMPTY_TTF), ("invalid.ttf", b"nope")])?;
        let mut zip = Zip::new(Cursor::new(zip_bytes), FontAnalysis::Full)?;

        let error = zip.select_all().unwrap_err();

        assert_eq!(
            error.to_string(),
            "invalid.ttf is not a valid nested installer file"
        );
        Ok(())
    }

    #[test]
    fn multiple_nested_candidates_do_not_infer_nested_installer() -> Result<()> {
        let zip_bytes = zip_with_files(&[
            ("first.exe", b"not an exe"),
            ("second.exe", b"not an exe"),
            ("valid.ttf", &EMPTY_TTF),
        ])?;

        let zip = Zip::new(Cursor::new(zip_bytes), FontAnalysis::Full)?;

        assert_eq!(zip.installers[0].r#type, Some(InstallerType::Zip));
        assert_eq!(zip.installers[0].nested_installer_type, None);
        assert!(zip.installers[0].nested_installer_files.is_empty());
        Ok(())
    }

    #[test]
    fn version_analysis_reads_only_selected_nested_font() -> Result<()> {
        let value = "Version 4.2"
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect::<Vec<_>>();
        let name_table_length = 18 + value.len();
        let mut valid = vec![0; 28 + name_table_length];
        valid[..4].copy_from_slice(&EMPTY_TTF[..4]);
        valid[4..6].copy_from_slice(&1u16.to_be_bytes());
        valid[12..16].copy_from_slice(b"name");
        valid[20..24].copy_from_slice(&28u32.to_be_bytes());
        valid[24..28].copy_from_slice(&(name_table_length as u32).to_be_bytes());
        valid[30..32].copy_from_slice(&1u16.to_be_bytes());
        valid[32..34].copy_from_slice(&18u16.to_be_bytes());
        valid[34..36].copy_from_slice(&3u16.to_be_bytes());
        valid[36..38].copy_from_slice(&1u16.to_be_bytes());
        valid[38..40].copy_from_slice(&0x0409u16.to_be_bytes());
        valid[40..42].copy_from_slice(&5u16.to_be_bytes());
        valid[42..44].copy_from_slice(&(value.len() as u16).to_be_bytes());
        valid[46..].copy_from_slice(&value);
        let mut invalid = EMPTY_TTF;
        invalid[4..6].copy_from_slice(&1u16.to_be_bytes());
        let zip_bytes = zip_with_files(&[("selected.ttf", &valid), ("ignored.ttf", &invalid)])?;
        let mut zip = Zip::new(Cursor::new(zip_bytes), FontAnalysis::Version)?;

        let analyses = zip.analyze_matches_with_metadata(&["selected.ttf".to_owned()])?;

        assert_eq!(analyses.len(), 1);
        assert_eq!(analyses[0].font_version.as_deref(), Some("4.2"));
        Ok(())
    }
}
