use std::{env, fs, path::PathBuf};

use cynic_codegen::registration::SchemaRegistration;

fn main() {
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
