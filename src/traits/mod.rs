mod ascii_ext;
mod installer_manifest;
#[cfg(feature = "cli")]
pub mod name;
pub mod path;

use std::{mem, rc::Rc, sync::LazyLock};

pub use ascii_ext::AsciiExt;
use html2text::{
    Comment, Element, Handle, config, local_name,
    render::{TaggedLine, TextDecorator},
};
pub use installer_manifest::InstallerManifestExt;
pub(crate) use installer_manifest::fix_relative_paths;
#[cfg(feature = "cli")]
pub use name::Name;
use regex::Regex;
use tracing::warn;
use winget_types::{
    Manifest, PackageVersion,
    installer::Architecture,
    locale::{DefaultLocaleManifest, LocaleManifest, ReleaseNotes},
    url::ReleaseNotesUrl,
};

use super::{
    analysis::installers::pe::{
        IMAGE_FILE_MACHINE_AM33, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM,
        IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_ARM64EC, IMAGE_FILE_MACHINE_ARM64X,
        IMAGE_FILE_MACHINE_ARMNT, IMAGE_FILE_MACHINE_I386, IMAGE_FILE_MACHINE_IA64,
        IMAGE_FILE_MACHINE_M32R, IMAGE_FILE_MACHINE_POWERPC, IMAGE_FILE_MACHINE_POWERPCFP,
        IMAGE_FILE_MACHINE_R4000, IMAGE_FILE_MACHINE_SH3, IMAGE_FILE_MACHINE_SH3DSP,
        IMAGE_FILE_MACHINE_SH4, IMAGE_FILE_MACHINE_SH5, IMAGE_FILE_MACHINE_THUMB,
        IMAGE_FILE_MACHINE_UNKNOWN,
    },
    github::{client::GitHubValues, graphql::types::Html},
};
use crate::analysis::installers::pe::PE;

pub trait FromMachine {
    fn from_machine(machine: u16) -> Self;
    fn try_from_machine(machine: u16) -> Option<Self>
    where
        Self: Sized;
}

impl FromMachine for Architecture {
    fn from_machine(machine: u16) -> Self {
        Self::try_from_machine(machine).unwrap_or_else(|| {
            warn!("Unrecognised PE machine type {machine:#06X}, treating it as neutral");
            Self::Neutral
        })
    }

    fn try_from_machine(machine: u16) -> Option<Self> {
        Some(match machine {
            IMAGE_FILE_MACHINE_AMD64
            | IMAGE_FILE_MACHINE_IA64
            | IMAGE_FILE_MACHINE_POWERPC
            | IMAGE_FILE_MACHINE_POWERPCFP
            | IMAGE_FILE_MACHINE_R4000
            | IMAGE_FILE_MACHINE_SH5 => Self::X64,
            IMAGE_FILE_MACHINE_AM33
            | IMAGE_FILE_MACHINE_I386
            | IMAGE_FILE_MACHINE_M32R
            | IMAGE_FILE_MACHINE_SH3
            | IMAGE_FILE_MACHINE_SH3DSP
            | IMAGE_FILE_MACHINE_SH4 => Self::X86,
            IMAGE_FILE_MACHINE_ARM64 | IMAGE_FILE_MACHINE_ARM64EC | IMAGE_FILE_MACHINE_ARM64X => {
                Self::Arm64
            }
            IMAGE_FILE_MACHINE_ARM | IMAGE_FILE_MACHINE_ARMNT | IMAGE_FILE_MACHINE_THUMB => {
                Self::Arm
            }
            IMAGE_FILE_MACHINE_UNKNOWN => Self::Neutral,
            _ => return None,
        })
    }
}

pub trait IntoWingetArchitecture {
    fn winget_architecture(&self) -> Architecture;
}

impl IntoWingetArchitecture for PE {
    fn winget_architecture(&self) -> Architecture {
        Architecture::from_machine(self.machine())
    }
}

#[derive(Default)]
struct GitHubHtmlDecorator;

const HEADER_MARKER: &str = "__KOMAC_HEADER__ ";

impl TextDecorator for GitHubHtmlDecorator {
    type Annotation = ();

    fn decorate_link_start(&mut self, _url: &str) -> (String, Self::Annotation) {
        (String::new(), ())
    }

    fn decorate_link_end(&mut self) -> String {
        String::new()
    }

    fn decorate_em_start(&self) -> (String, Self::Annotation) {
        (String::new(), ())
    }

    fn decorate_em_end(&self) -> String {
        String::new()
    }

    fn decorate_strong_start(&self) -> (String, Self::Annotation) {
        (String::new(), ())
    }

    fn decorate_strong_end(&self) -> String {
        String::new()
    }

    fn decorate_strikeout_start(&self) -> (String, Self::Annotation) {
        (String::new(), ())
    }

    fn decorate_strikeout_end(&self) -> String {
        String::new()
    }

    fn decorate_code_start(&self) -> (String, Self::Annotation) {
        (String::new(), ())
    }

    fn decorate_code_end(&self) -> String {
        String::new()
    }

    fn decorate_preformat_first(&self) -> Self::Annotation {}

    fn decorate_preformat_cont(&self) -> Self::Annotation {}

    fn decorate_image(&mut self, _src: &str, _title: &str) -> (String, Self::Annotation) {
        (String::new(), ())
    }

    fn header_prefix(&self, _level: usize) -> String {
        String::from(HEADER_MARKER)
    }

    fn quote_prefix(&self) -> String {
        String::from("> ")
    }

    fn unordered_item_prefix(&self) -> String {
        String::from("- ")
    }

    fn ordered_item_prefix(&self, i: i64) -> String {
        format!("{i}. ")
    }

    fn make_subblock_decorator(&self) -> Self {
        Self
    }

    fn finalise(&mut self, _links: Vec<String>) -> Vec<TaggedLine<()>> {
        Vec::new()
    }
}

pub trait FromHtml {
    fn from_html(html: &Html) -> Option<Self>
    where
        Self: Sized;
}

fn add_section_spacing(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut seen_header = false;
    let mut previous_line_blank = true;

    for line in text.lines() {
        let is_header = line.starts_with(HEADER_MARKER);
        if is_header && seen_header && !previous_line_blank {
            output.push('\n');
        }
        // Headings in tables and blockquotes can place markers inside a line.
        // Copy directly into the output without allocating a replacement per line.
        for part in line.split(HEADER_MARKER) {
            output.push_str(part);
        }
        output.push('\n');
        seen_header |= is_header;
        previous_line_blank = line.trim().is_empty();
    }

    output
}

fn unbulleted_nested_list(item: &Handle) -> Option<Handle> {
    let Element { name, attrs, .. } = &item.data else {
        return None;
    };
    if name.local != local_name!("li") {
        return None;
    }
    let attrs = attrs.borrow();
    let style = &attrs
        .iter()
        .find(|attr| attr.name.local == local_name!("style"))?
        .value;
    let (_, value) = style
        .rsplit(';')
        .filter_map(|declaration| declaration.split_once(':'))
        .find(|(property, _)| property.trim().eq_ignore_ascii_case("list-style-type"))?;
    if !value.trim().eq_ignore_ascii_case("none") {
        return None;
    }

    let children = item.children.borrow();
    let mut content = children.iter().filter(|child| match child.data {
        Comment { .. } => false,
        Element { .. } => true,
        _ => {
            let mut text = Vec::new();
            child.serialize(&mut text).is_err() || !text.iter().all(u8::is_ascii_whitespace)
        }
    });
    let list = content.next()?;
    if content.next().is_none()
        && matches!(&list.data, Element { name, .. } if name.local == local_name!("ul"))
    {
        return Some(Rc::clone(list));
    }
    None
}

fn flatten_unbulleted_lists(document: &Handle) {
    let mut pending = vec![Rc::clone(document)];
    let mut lists = Vec::new();
    while let Some(node) = pending.pop() {
        pending.extend(node.children.borrow().iter().cloned());
        if matches!(&node.data, Element { name, .. } if name.local == local_name!("ul")) {
            lists.push(node);
        }
    }

    // Process inner lists first so that promoting their items also removes nested wrappers.
    for list in lists.into_iter().rev() {
        let mut children = list.children.borrow_mut();
        for item in mem::take(&mut *children) {
            if let Some(nested) = unbulleted_nested_list(&item) {
                children.extend(nested.children.take().into_iter().inspect(|child| {
                    child.parent.set(Some(Rc::downgrade(&list)));
                }));
            } else {
                children.push(item);
            }
        }
    }
}

pub(crate) fn html_to_plain_text(html: &Html) -> Option<String> {
    // Strings that have whitespace before newlines get escaped and treated as literal strings
    // in YAML so this regex identifies any amount of whitespace and duplicate newlines.
    static NEWLINE_REGEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+\n").unwrap());
    // GitHub release notes often end with compare lines such as:
    // "Full Changelog: v2.14.0...v2.15.0" or "Full Changelog: 2.14.0...2.15.0".
    // Remove any line containing a tag/version compare range.
    static COMPARE_RANGE_LINE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?im)^[^\n]*\b[0-9A-Za-z][0-9A-Za-z._+-]*\.\.\.[0-9A-Za-z][0-9A-Za-z._+-]*[^\n]*\n?",
        )
        .unwrap()
    });

    let formatter = config::with_decorator(GitHubHtmlDecorator);
    let dom = formatter.parse_html(html.as_bytes()).ok()?;
    flatten_unbulleted_lists(&dom.document);
    let tree = formatter.dom_to_render_tree(&dom).ok()?;
    formatter
        .render_to_string(tree, usize::MAX)
        .ok()
        .and_then(|text| {
            let normalized_text = COMPARE_RANGE_LINE_REGEX.replace_all(&text, "");
            let normalized_text = NEWLINE_REGEX.replace_all(&normalized_text, "\n");
            let normalized_text = add_section_spacing(&normalized_text);
            let normalized_text = normalized_text.replace("\\r\\n", "\n").replace("\\n", "\n");
            let text = normalized_text.trim();
            (!text.is_empty()).then(|| text.to_owned())
        })
}

impl FromHtml for ReleaseNotes {
    fn from_html(html: &Html) -> Option<Self> {
        html_to_plain_text(html).and_then(|text| Self::new(text).ok())
    }
}

pub trait LocaleExt {
    fn update(
        &mut self,
        package_version: &PackageVersion,
        github_values: &mut Option<GitHubValues>,
        release_notes_url: Option<&ReleaseNotesUrl>,
    );
}

impl LocaleExt for LocaleManifest {
    fn update(
        &mut self,
        package_version: &PackageVersion,
        github_values: &mut Option<GitHubValues>,
        release_notes_url: Option<&ReleaseNotesUrl>,
    ) {
        self.package_version.clone_from(package_version);
        self.release_notes_url = release_notes_url
            .or_else(|| github_values.as_ref()?.release_notes_url())
            .cloned();
        self.manifest_type = Self::TYPE;
        self.update_manifest_version();
    }
}

impl LocaleExt for DefaultLocaleManifest {
    fn update(
        &mut self,
        package_version: &PackageVersion,
        github_values: &mut Option<GitHubValues>,
        release_notes_url: Option<&ReleaseNotesUrl>,
    ) {
        self.package_version.clone_from(package_version);
        if self.publisher_url.is_none() {
            self.publisher_url = github_values
                .as_mut()
                .map(|values| mem::take(&mut values.publisher_url));
        }
        if self.publisher_support_url.is_none() {
            self.publisher_support_url = github_values
                .as_mut()
                .and_then(|values| values.issues_url.take());
        }
        if self.package_url.is_none() {
            self.package_url = github_values
                .as_ref()
                .map(|values| values.package_url.clone());
        }
        if self.license_url.is_none() {
            self.license_url = github_values
                .as_mut()
                .and_then(|values| values.license_url.take());
        }
        if self.tags.is_empty() {
            self.tags = github_values
                .as_mut()
                .map(|values| mem::take(&mut values.topics))
                .unwrap_or_default();
        }
        self.release_notes_url = release_notes_url
            .or_else(|| github_values.as_ref()?.release_notes_url())
            .cloned();
        self.release_notes = github_values
            .as_mut()
            .and_then(|values| values.release_notes.take());
        self.manifest_type = Self::TYPE;
        self.update_manifest_version();
    }
}

#[cfg(test)]
mod html_tests {
    use super::*;

    #[test]
    fn headings_in_table_cells_do_not_leak_markers() {
        let html = Html::from(
            "<table><tr><td><h3>Tile overlay</h3></td>\
             <td><h3>Lighter renderers</h3></td>\
             <td><h3>Dependable captures</h3></td></tr></table>",
        );
        let text = html_to_plain_text(&html).unwrap();

        assert!(!text.contains("__KOMAC_HEADER__"));
        for heading in ["Tile overlay", "Lighter renderers", "Dependable captures"] {
            assert!(text.contains(heading));
        }
    }

    #[test]
    fn nested_headings_do_not_leak_markers() {
        let html = Html::from("<blockquote><h2>Important</h2><p>Details</p></blockquote>");
        let text = html_to_plain_text(&html).unwrap();

        assert!(!text.contains("__KOMAC_HEADER__"));
        assert!(text.contains("> Important"));
        assert!(text.contains("Details"));
    }

    #[test]
    fn top_level_headings_keep_section_spacing() {
        let html = Html::from("<h2>First</h2><p>Details</p><h2>Second</h2><p>More</p>");

        assert_eq!(
            html_to_plain_text(&html).as_deref(),
            Some("First\nDetails\n\nSecond\nMore")
        );
    }

    #[test]
    fn trailing_whitespace_and_duplicate_newlines_are_removed() {
        let html = Html::from("<pre>First  \n\nSecond\t\n</pre>");

        assert_eq!(html_to_plain_text(&html).as_deref(), Some("First\nSecond"));
    }

    #[test]
    fn paragraphs_keep_compact_spacing() {
        let html = Html::from("<p>First paragraph.</p><p>Second paragraph.</p>");

        assert_eq!(
            html_to_plain_text(&html).as_deref(),
            Some("First paragraph.\nSecond paragraph.")
        );
    }
}

#[cfg(test)]
mod machine_tests {
    use super::*;

    #[test]
    fn unknown_machine_does_not_panic_or_infer_embedded_architecture() {
        assert_eq!(Architecture::try_from_machine(52048), None);
        assert_eq!(Architecture::from_machine(52048), Architecture::Neutral);
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;
    use winget_types::installer::Architecture;

    use super::{
        FromMachine, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386,
        IMAGE_FILE_MACHINE_UNKNOWN,
    };

    #[rstest]
    #[case(IMAGE_FILE_MACHINE_AMD64, Architecture::X64)]
    #[case(IMAGE_FILE_MACHINE_I386, Architecture::X86)]
    #[case(IMAGE_FILE_MACHINE_ARM64, Architecture::Arm64)]
    #[case(IMAGE_FILE_MACHINE_UNKNOWN, Architecture::Neutral)]
    #[case(0x5064, Architecture::Neutral)] // RISC-V 64
    #[case(0x6264, Architecture::Neutral)] // LoongArch 64
    #[case(u16::MAX, Architecture::Neutral)]
    fn from_machine(#[case] machine: u16, #[case] expected: Architecture) {
        assert_eq!(Architecture::from_machine(machine), expected);
    }
}
