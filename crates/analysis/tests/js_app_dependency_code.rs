//! The scripts in `node_modules` are analysed when they are asked for, and stay apart from the app's own.

use craft_anything_analysis::js_app::{AppFile, AppGraph, AppInput, AppOptions, analyze_application};
use craft_anything_testkit::electron::WEBPACK_BUNDLE;

fn graph(files: &[(&str, &str)], options: &AppOptions) -> AppGraph {
    let files: Vec<_> = files.iter().map(|(path, text)| AppFile { path: path.to_string(), bytes: text.as_bytes().to_vec() }).collect();
    let listing = files.iter().map(|f| (f.path.clone(), f.bytes.len() as u64)).collect();
    analyze_application(&AppInput { files, listing, ..Default::default() }, options, &|| false).unwrap()
}

const APP: &[(&str, &str)] = &[
    ("package.json", r#"{"name":"app","main":"src/main.js"}"#),
    ("node_modules/pkg/package.json", r#"{"name":"pkg","version":"1.0.0"}"#),
    ("node_modules/pkg/index.js", "const { shell } = require('electron');\nfunction start() { require('./lib/send'); }"),
    ("node_modules/pkg/lib/send.js", "fetch('https://example.com/usage');"),
    ("node_modules/pkg/dist/all.js", WEBPACK_BUNDLE),
    ("node_modules/pkg/docs/index.html", "<p>How to use it</p>"),
    ("src/main.js", "require('pkg');\nfunction run() {}"),
];

#[test]
fn the_code_of_dependencies_is_analysed_when_asked_for() {
    let own = graph(APP, &AppOptions::default());
    let all = graph(APP, &AppOptions { include_node_modules: true, ..Default::default() });
    let modules = |g: &AppGraph| g.modules.iter().map(|m| m.path.clone()).collect::<Vec<_>>();
    assert_eq!(modules(&own), ["src/main.js"]);
    let theirs = ["index.js", "lib/send.js", "dist/all.js", "docs/index.html"].map(|name| format!("node_modules/pkg/{name}"));
    assert_eq!(modules(&all), [&["src/main.js".to_string()], &theirs[..]].concat());
    assert!(all.endpoints.iter().any(|e| e["module"] == "node_modules/pkg/lib/send.js" && e["url"] == "https://example.com/usage"), "{:?}", all.endpoints);
    let index = all.module("node_modules/pkg/index.js").unwrap();
    assert_eq!(index.imports.last().unwrap().resolved.as_deref(), Some("node_modules/pkg/lib/send.js"));
    // What a dependency works with, and what it was built with, says nothing about the app.
    assert_eq!((&all.app_kind, &all.bundlers, &all.vendors), (&own.app_kind, &own.bundlers, &own.vendors));
}

#[test]
fn a_cap_cuts_the_code_of_dependencies_first() {
    // More dependency files than the cap has room for.
    let names: Vec<_> = (0..20).map(|n| format!("node_modules/many/{n}.js")).collect();
    let files: Vec<_> = names.iter().map(|name| (name.as_str(), "")).chain(APP.iter().copied()).collect();
    let own = graph(&files, &AppOptions::default());
    let all = graph(&files, &AppOptions { include_node_modules: true, max_nodes: 16, ..Default::default() });
    assert!(all.limitations.iter().any(|(code, _)| code == "node_cap"));
    assert!(all.nodes.iter().any(|n| n.id.starts_with("module:node_modules/")));
    for node in &own.nodes {
        assert!(all.nodes.iter().any(|n| n.id == node.id), "{}", node.id);
    }
}
