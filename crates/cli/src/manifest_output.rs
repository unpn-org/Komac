use std::{
    io::{StdoutLock, Write as _},
    sync::LazyLock,
};

use anstream::AutoStream;
use owo_colors::{OwoColorize, Style, colors::css::SlateGrey};
use tree_sitter_highlight::{Highlight, HighlightConfiguration, HighlightEvent, Highlighter};

pub fn print_changes<I, S>(contents: I)
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut lock = anstream::stdout().lock();

    for content in contents {
        print_manifest(&mut lock, content.as_ref());
        let _ = writeln!(lock);
    }
}

pub fn print_manifest(lock: &mut AutoStream<StdoutLock<'static>>, manifest: &str) {
    const COMMENT: &str = "comment";
    const PROPERTY: &str = "property";
    const STRING: &str = "string";
    const HIGHLIGHT_NAMES: [&str; 3] = [COMMENT, STRING, PROPERTY];
    const YAML: &str = "yaml";

    static YAML_CONFIG: LazyLock<HighlightConfiguration> = LazyLock::new(|| {
        let mut config = HighlightConfiguration::new(
            tree_sitter_yaml::LANGUAGE.into(),
            YAML,
            tree_sitter_yaml::HIGHLIGHTS_QUERY,
            <&str>::default(),
            <&str>::default(),
        )
        .unwrap();
        config.configure(&HIGHLIGHT_NAMES);
        config
    });

    let mut highlighter = Highlighter::new();
    let highlights = highlighter
        .highlight(&YAML_CONFIG, manifest.as_bytes(), None, None, |_| None)
        .unwrap();

    let mut current_highlight: Option<Highlight> = None;
    for event in highlights {
        match event {
            Ok(HighlightEvent::Source { start, end }) => {
                let source = &manifest[start..end];
                let mut style = Style::new();
                if let Some(highlight) = current_highlight {
                    match HIGHLIGHT_NAMES[highlight.0] {
                        COMMENT => style = style.fg::<SlateGrey>(),
                        PROPERTY => style = style.green(),
                        STRING
                            if source.chars().all(|char| {
                                char.is_ascii_digit() || char.is_ascii_punctuation()
                            }) =>
                        {
                            style = style.blue();
                        }
                        _ => {}
                    }
                }
                let _ = write!(lock, "{}", source.style(style));
            }
            Ok(HighlightEvent::HighlightStart(highlight)) => current_highlight = Some(highlight),
            Ok(HighlightEvent::HighlightEnd) => current_highlight = None,
            Err(_) => {}
        }
    }
}
