use std::{
    env, fs,
    path::{Path, PathBuf},
};

use cynic_codegen::registration::SchemaRegistration;
use vergen_gix::{Emitter, Gix};

fn main() {
    emit_build_commit();
    let repository = github_origin().unwrap_or_default();
    println!("cargo:rustc-env=KOMAC_BUILD_REPOSITORY={repository}");

    cynic_codegen::register_schema("github")
        .from_sdl_file("assets/github.graphql")
        .and_then(SchemaRegistration::as_default)
        .expect("failed to register the GitHub GraphQL schema");

    // Cynic writes the entire schema on one line, which slows Clippy's source lookups.
    let schema = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR should be set"))
        .join("cynic-schemas/github.rs");
    let source = fs::read_to_string(&schema).expect("failed to read the generated GitHub schema");
    let parsed = syn::parse_file(&source).expect("failed to parse the generated GitHub schema");
    fs::write(schema, prettyplease::unparse(&parsed))
        .expect("failed to format the generated GitHub schema");
}

fn emit_build_commit() {
    println!("cargo:rerun-if-env-changed=VERGEN_GIT_SHA");
    println!("cargo:rerun-if-env-changed=VERGEN_GIT_COMMIT_DATE");
    if Path::new(".cargo_vcs_info.json").exists() {
        println!("cargo:rerun-if-changed=.cargo_vcs_info.json");
    }

    // Cargo source packages can provide a commit through .cargo_vcs_info.json.
    let gix = Gix::builder()
        .sha(false)
        .commit_date(true)
        .vcs_info_fallback(true)
        .build();
    Emitter::default()
        .quiet()
        .add_instructions(&gix)
        .and_then(|emitter| emitter.emit_and_set())
        .expect("failed to determine the git commit");

    let commit = vergen_var("VERGEN_GIT_SHA");
    let short_commit = commit.as_deref().map(|sha| sha.get(..8).unwrap_or(sha));
    let date = vergen_var("VERGEN_GIT_COMMIT_DATE");
    let suffix = match (short_commit, date.as_deref()) {
        (Some(sha), Some(date)) => format!(" ({sha} {date})"),
        (Some(part), None) | (None, Some(part)) => format!(" ({part})"),
        (None, None) => String::new(),
    };

    println!(
        "cargo:rustc-env=KOMAC_BUILD_COMMIT={}",
        commit.as_deref().unwrap_or_default()
    );
    println!("cargo:rustc-env=KOMAC_BUILD_VERSION_SUFFIX={suffix}");
}

fn vergen_var(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .filter(|value| !value.is_empty() && value != "VERGEN_IDEMPOTENT_OUTPUT")
}

fn github_origin() -> Option<String> {
    let repository = gix::discover(".").ok()?;
    let config = repository.common_dir().join("config");
    if config.is_file() {
        println!("cargo:rerun-if-changed={}", config.display());
    }

    let origin = repository.find_remote("origin").ok()?;
    let url = origin.url(gix::remote::Direction::Fetch)?;
    if !url.host()?.eq_ignore_ascii_case("github.com") {
        return None;
    }

    let path = str::from_utf8(&url.path).ok()?.trim_matches('/');
    let name = path.strip_suffix(".git").unwrap_or(path);
    (!name.contains(['\r', '\n'])).then(|| name.to_owned())
}
