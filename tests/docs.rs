//! Keeps docs/rules.md in step with the rules cek actually has.

use std::fs;
use std::path::Path;

use regex::Regex;

#[test]
fn every_rule_is_documented() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let docs = fs::read_to_string(root.join("docs/rules.md")).unwrap();
    let id = Regex::new(r"CEK-[A-Z]{3}-\d{3}").unwrap();

    let mut sources = vec![fs::read_to_string(root.join("rules/builtin.yaml")).unwrap()];
    for entry in fs::read_dir(root.join("src")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "rs") {
            sources.push(fs::read_to_string(path).unwrap());
        }
    }
    let mut missing: Vec<String> = sources
        .iter()
        .flat_map(|s| id.find_iter(s).map(|m| m.as_str().to_string()))
        .filter(|i| !docs.contains(i.as_str()))
        .collect();
    missing.sort();
    missing.dedup();
    assert!(missing.is_empty(), "add these to docs/rules.md: {missing:?}");
}
