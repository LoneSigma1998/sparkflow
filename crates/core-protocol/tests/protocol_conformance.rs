use std::path::PathBuf;
use wit_parser::Resolve;

#[test]
fn plugin_wit_files_parse_with_wit_parser() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    for relative in [
        "protocols/plugin-wit/current/plugin.wit",
        "protocols/plugin-wit/historical/plugin-v1.wit",
    ] {
        let mut resolve = Resolve::default();
        resolve
            .push_file(root.join(relative))
            .unwrap_or_else(|error| panic!("{relative} must parse: {error}"));
    }
}
